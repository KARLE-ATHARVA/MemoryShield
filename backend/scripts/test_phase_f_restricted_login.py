"""Test Phase F privileges using a temporary restricted PostgreSQL login.

SAFETY:
- Both database URLs must target memoryshield_test on port 5434.
- PostgreSQL must be the dedicated local test instance.
- Creates a random, temporary LOGIN role.
- Generates an in-memory password.
- Does not modify application data or existing roles.
- Removes temporary grants and the role during cleanup.
- Does not activate recovery.
"""

from __future__ import annotations

import os
import secrets
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database.phase_f_privileges import inspect_api_privileges

READ_TABLES = (
    "memory_workspaces",
    "recovery_replay_fixtures",
    "recovery_replay_approvals",
    "recovery_verification_runs",
)


def validate_database_urls() -> str:
    """Require both configured database URLs to use the test database."""

    for name in ("DATABASE_URL", "TEST_DATABASE_URL"):
        value = os.environ.get(name)

        assert value, f"{name} is missing"

        parsed = make_url(value)

        assert parsed.database == "memoryshield_test", f"Unsafe database in {name}"

        assert parsed.port == 5434, f"Unexpected PostgreSQL port in {name}"

    return os.environ["TEST_DATABASE_URL"]


def expect_permission_denied(
    connection,
    label: str,
    sql: str,
) -> None:
    """Require a prohibited operation to fail with SQLSTATE 42501."""

    try:
        with connection.begin_nested():
            connection.execute(text(sql))

    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None)

        if sqlstate is None:
            sqlstate = getattr(exc.orig, "pgcode", None)

        if sqlstate != "42501":
            raise AssertionError(
                f"{label}: expected SQLSTATE 42501, got {sqlstate}"
            ) from exc

        print(f"PASS: {label} rejected (42501)")
        return

    raise AssertionError(f"SECURITY FAILURE: {label} was permitted")


def main() -> None:
    """Provision, test and remove an isolated temporary login."""

    url = validate_database_urls()

    role = f"ms_f5_probe_{uuid4().hex[:16]}"
    password = secrets.token_hex(32)

    admin_engine = create_engine(
        url,
        pool_pre_ping=True,
    )

    probe_engine = None
    role_created = False

    table_list = ", ".join(f"public.{table_name}" for table_name in READ_TABLES)

    try:
        # -------------------------------------------------------
        # 1. Confirm isolated test database and admin identity.
        # -------------------------------------------------------

        with admin_engine.connect() as connection:
            actual_database = connection.execute(
                text("SELECT current_database()")
            ).scalar_one()

            assert actual_database == "memoryshield_test"

            admin_is_superuser = connection.execute(
                text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            ).scalar_one()

            assert admin_is_superuser, (
                "This test requires a local PostgreSQL administrator"
            )

        print("PASS: Isolated database confirmed")

        # -------------------------------------------------------
        # 2. Create temporary restricted PostgreSQL login.
        # -------------------------------------------------------

        # Role and password contain only generated hexadecimal
        # characters. No user-supplied SQL identifiers are used.

        with admin_engine.begin() as connection:
            connection.exec_driver_sql(
                f"CREATE ROLE {role} "
                f"LOGIN PASSWORD '{password}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOREPLICATION NOBYPASSRLS NOINHERIT"
            )

        role_created = True

        with admin_engine.begin() as connection:
            connection.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {role}")

            connection.exec_driver_sql(f"GRANT SELECT ON {table_list} TO {role}")

        print("PASS: Temporary restricted role created")

        # -------------------------------------------------------
        # 3. Establish a real connection under restricted login.
        # -------------------------------------------------------

        probe_url = make_url(url).set(
            username=role,
            password=password,
        )

        probe_engine = create_engine(
            probe_url,
            pool_pre_ping=True,
        )

        with (
            probe_engine.connect() as connection,
            connection.begin(),
        ):
            actual_database = connection.execute(
                text("SELECT current_database()")
            ).scalar_one()

            actual_role = connection.execute(text("SELECT current_user")).scalar_one()

            assert actual_database == "memoryshield_test"
            assert actual_role == role

            print("Database:", actual_database)
            print("Restricted login:", actual_role)

            # ------------------------------------------------
            # 4. Verify database principal security policy.
            # ------------------------------------------------

            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as session:
                decision = inspect_api_privileges(
                    session,
                    expected_role=role,
                )

            assert decision.safe, "Restricted-role policy failed: " + ", ".join(
                decision.reasons
            )

            print("PASS: Restricted principal policy")

            # ------------------------------------------------
            # 5. Confirm the role cannot create schema objects.
            # ------------------------------------------------

            can_create = connection.execute(
                text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")
            ).scalar_one()

            assert not can_create, "Unsafe CREATE privilege on public schema"

            print("PASS: Schema CREATE privilege denied")

            # ------------------------------------------------
            # 6. Attempt prohibited SQL operations.
            # ------------------------------------------------

            probes = (
                (
                    "Forge replay approval",
                    "INSERT INTO recovery_replay_approvals DEFAULT VALUES",
                ),
                (
                    "Forge approval revocation",
                    "INSERT INTO recovery_replay_approval_revocations DEFAULT VALUES",
                ),
                (
                    "Forge verification record",
                    "INSERT INTO recovery_verification_runs DEFAULT VALUES",
                ),
                (
                    "Modify replay evidence",
                    "UPDATE recovery_replay_results SET outcome = outcome WHERE FALSE",
                ),
                (
                    "Delete replay evidence",
                    "DELETE FROM recovery_replay_results WHERE FALSE",
                ),
                (
                    "Truncate replay history",
                    "TRUNCATE recovery_replay_results",
                ),
                (
                    "Directly activate recovery",
                    "UPDATE memory_workspaces SET active_generation_id = active_generation_id WHERE FALSE",
                ),
                (
                    "Disable immutable-evidence trigger",
                    "ALTER TABLE recovery_replay_results DISABLE TRIGGER ALL",
                ),
                (
                    "Assume administrator role",
                    "SET ROLE memoryshield",
                ),
            )

            for label, statement in probes:
                expect_permission_denied(
                    connection,
                    label,
                    statement,
                )

        print("\nPASS: All temporary restricted-login security probes rejected.")

    finally:
        # -------------------------------------------------------
        # 7. Release temporary connection and remove role.
        # -------------------------------------------------------

        if probe_engine is not None:
            probe_engine.dispose()

        try:
            if role_created:
                with admin_engine.begin() as connection:
                    connection.exec_driver_sql(
                        f"REVOKE SELECT ON {table_list} FROM {role}"
                    )

                    connection.exec_driver_sql(
                        f"REVOKE USAGE ON SCHEMA public FROM {role}"
                    )

                    connection.exec_driver_sql(f"DROP ROLE {role}")

                print("PASS: Temporary PostgreSQL role removed")

        finally:
            admin_engine.dispose()


if __name__ == "__main__":
    main()
