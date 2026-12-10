"""One-time local C8 verifier-role provisioning; never touches production.

Requires ENVIRONMENT=test, valid admin URLs and an isolated PostgreSQL
cluster on localhost:5434. No default passwords or role recreation.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
SECRET = ROOT / ".phase_f_verifier_credentials.json"
ROLE = "memoryshield_verifier"
READ_TABLES = (
    "memory_workspaces",
    "memory_agent_workspace_grants",
    "memory_generations",
    "generation_claim_versions",
    "claims",
    "claim_versions",
    "sources",
    "retrieval_events",
    "recovery_jobs",
    "memory_security_audit",
    "recovery_replay_fixtures",
    "recovery_replay_results",
    "recovery_approvals_v2",
    "recovery_approval_v2_revocations",
    "recovery_verification_runs",
)


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    urls = [make_url(os.environ[k]) for k in ("DATABASE_URL", "TEST_DATABASE_URL")]
    if any(
        u.database != "memoryshield_test"
        or u.port != 5434
        or u.host not in ("localhost", "127.0.0.1")
        or u.username != "memoryshield"
        for u in urls
    ):
        raise RuntimeError("ISOLATED_LOCAL_TEST_DATABASE_REQUIRED")
    if SECRET.exists():
        raise RuntimeError("VERIFIER_SECRET_FILE_ALREADY_EXISTS")
    engine = create_engine(urls[1], pool_pre_ping=True)
    password = secrets.token_urlsafe(48)
    created_secret = False
    try:
        with engine.connect() as conn:
            if conn.scalar(text("SELECT current_database()")) != "memoryshield_test":
                raise RuntimeError("WRONG_DATABASE")
            if not conn.scalar(
                text("SELECT rolsuper FROM pg_roles WHERE rolname=current_user")
            ):
                raise RuntimeError("ADMINISTRATOR_REQUIRED")
            if conn.scalar(
                text("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=:role)"),
                {"role": ROLE},
            ):
                raise RuntimeError("VERIFIER_ROLE_ALREADY_EXISTS")
            for table in READ_TABLES:
                exists = conn.scalar(
                    text("SELECT to_regclass(:name) IS NOT NULL"),
                    {"name": f"public.{table}"},
                )
                if not exists:
                    raise RuntimeError(f"REQUIRED_C8_TABLE_MISSING: {table}")

        # Create 0600 secret before committing role creation. Do not leak
        # the password in logs or through repr(URL).
        fd = os.open(SECRET, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        created_secret = True
        with os.fdopen(fd, "w") as output:
            json.dump({"role_name": ROLE, "password": password}, output)
            output.flush()
            os.fsync(output.fileno())

        with engine.begin() as conn:
            quoted_password = password.replace("'", "''")
            conn.exec_driver_sql(
                f"CREATE ROLE {ROLE} LOGIN PASSWORD '{quoted_password}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
            )
            conn.exec_driver_sql(
                f"GRANT CONNECT ON DATABASE memoryshield_test TO {ROLE}"
            )
            conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {ROLE}")
            for table in READ_TABLES:
                conn.exec_driver_sql(f"GRANT SELECT ON public.{table} TO {ROLE}")
            conn.exec_driver_sql(
                f"GRANT INSERT ON public.recovery_verification_runs TO {ROLE}"
            )
        print("PASS: restricted verifier provisioned; secret stored locally (mode 600)")
    except BaseException:
        if created_secret:
            SECRET.unlink(missing_ok=True)
        raise
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
