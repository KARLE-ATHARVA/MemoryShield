"""Provision a restricted Phase F API login on the isolated test database.

This is test-environment provisioning, not production deployment.

The script:
- Verifies both DB URLs target memoryshield_test:5434.
- Requires explicit opt-in.
- Requires a password supplied through the environment.
- Creates memoryshield_api as a non-superuser login.
- Does not grant protected application table writes.
- Refuses to alter an existing role.
- Does not modify application data or activation state.

PostgreSQL roles are cluster-wide. Use only on a dedicated local
test cluster, not on a shared or production PostgreSQL instance.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROLE = "memoryshield_api"
DATABASE = "memoryshield_test"
PORT = 5434


def require_safe_environment() -> str:
    if os.environ.get("PHASE_F_ALLOW_TEST_ROLE_PROVISION") != "YES":
        raise RuntimeError("TEST_ROLE_PROVISION_NOT_AUTHORIZED")

    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")

    urls = []

    for name in ("DATABASE_URL", "TEST_DATABASE_URL"):
        value = os.environ.get(name)

        if not value:
            raise RuntimeError(f"{name}_MISSING")

        parsed = make_url(value)

        if parsed.database != DATABASE or parsed.port != PORT:
            raise RuntimeError(f"UNSAFE_DATABASE_TARGET:{name}")

        urls.append(value)

    return urls[1]


def main() -> None:
    url = require_safe_environment()

    password = os.environ.get("PHASE_F_TEST_API_PASSWORD")

    if not password or len(password) < 32:
        raise RuntimeError("TEST_API_PASSWORD_MISSING_OR_TOO_SHORT")

    engine = create_engine(url, pool_pre_ping=True)

    try:
        with engine.begin() as connection:
            current_database = connection.scalar(text("SELECT current_database()"))

            current_role = connection.scalar(text("SELECT current_user"))

            is_superuser = connection.scalar(
                text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            )

            if current_database != DATABASE:
                raise RuntimeError("UNSAFE_DATABASE_CONNECTION")

            if not is_superuser:
                raise RuntimeError("ADMIN_ROLE_REQUIRED")

            exists = connection.scalar(
                text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :role)"),
                {"role": ROLE},
            )

            if exists:
                raise RuntimeError("API_ROLE_ALREADY_EXISTS_DO_NOT_OVERWRITE")

            # This script uses a fixed, trusted role identifier.
            # SQL-escape the environment-supplied password.
            escaped_password = password.replace("'", "''")

            connection.exec_driver_sql(
                f"CREATE ROLE {ROLE} "
                f"LOGIN PASSWORD '{escaped_password}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOREPLICATION NOBYPASSRLS NOINHERIT"
            )

            connection.exec_driver_sql(
                f"GRANT CONNECT ON DATABASE {DATABASE} TO {ROLE}"
            )

            connection.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {ROLE}")

            print("Database:", current_database)
            print("Administrative connection:", current_role)
            print("Created restricted login:", ROLE)

        # Verify using actual login credentials.
        api_url = make_url(url).set(
            username=ROLE,
            password=password,
        )

        api_engine = create_engine(api_url, pool_pre_ping=True)

        try:
            with api_engine.connect() as connection:
                result = connection.execute(
                    text("SELECT current_user, current_database()")
                ).one()

                assert result[0] == ROLE
                assert result[1] == DATABASE

                print("PASS: Restricted login authenticated")
        finally:
            api_engine.dispose()

        print("PASS: Restricted test API identity provisioned")
        print("NOTE: Normal application privileges have not been granted.")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
