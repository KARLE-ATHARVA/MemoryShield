"""Provision two restricted agent logins only on local memoryshield_test."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

DATABASE = "memoryshield_test"
ROLES = ("memoryshield_agent_agent_a", "memoryshield_agent_agent_b")
SECRET_FILE = Path(__file__).resolve().parents[1] / ".phase_f_agent_credentials.json"
READ_TABLES = (
    "memory_workspaces",
    "memory_generations",
    "generation_claim_versions",
    "claims",
    "claim_versions",
    "sources",
    "retrieval_events",
    "agent_decisions",
)


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    urls = [
        make_url(os.environ[name]) for name in ("DATABASE_URL", "TEST_DATABASE_URL")
    ]
    if any(url.database != DATABASE or url.port != 5434 for url in urls):
        raise RuntimeError("UNSAFE_DATABASE_TARGET")
    if SECRET_FILE.exists():
        raise RuntimeError("CREDENTIAL_FILE_ALREADY_EXISTS")
    engine = create_engine(urls[0], pool_pre_ping=True)
    passwords = {role: secrets.token_urlsafe(36) for role in ROLES}
    secret_created = False
    try:
        # Create credential file securely before committing database roles.
        # PostgreSQL role creation is transactional.
        fd = os.open(
            SECRET_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        secret_created = True
        with os.fdopen(fd, "w") as secret_handle:
            json.dump({"roles": passwords}, secret_handle, sort_keys=True)
            secret_handle.flush()
            os.fsync(secret_handle.fileno())

        with engine.begin() as conn:
            if conn.scalar(text("SELECT current_database()")) != DATABASE:
                raise RuntimeError("UNSAFE_DATABASE_CONNECTION")
            if not conn.scalar(
                text("SELECT rolsuper FROM pg_roles WHERE rolname=current_user")
            ):
                raise RuntimeError("ADMIN_ROLE_REQUIRED")
            if conn.scalar(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = ANY(:roles))"
                ),
                {"roles": list(ROLES)},
            ):
                raise RuntimeError("AGENT_ROLE_ALREADY_EXISTS")
            for role in ROLES:
                password = passwords[role].replace("'", "''")
                conn.exec_driver_sql(
                    f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
                )
                conn.exec_driver_sql(f"GRANT CONNECT ON DATABASE {DATABASE} TO {role}")
                conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {role}")
                for table in READ_TABLES:
                    conn.exec_driver_sql(f"GRANT SELECT ON public.{table} TO {role}")
                conn.exec_driver_sql(
                    f"GRANT SELECT ON public.memory_agent_workspace_grants TO {role}"
                )
                for table in (
                    "retrieval_events",
                    "agent_decisions",
                    "dependency_edges",
                ):
                    conn.exec_driver_sql(f"GRANT INSERT ON public.{table} TO {role}")
        print(
            "Provisioned two restricted Phase F agent roles; credentials stored locally."
        )
    except BaseException:
        if secret_created:
            SECRET_FILE.unlink(missing_ok=True)
        raise
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
