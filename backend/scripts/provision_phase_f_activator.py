"""Provision the isolated test-only F6 activator login, once.

Never uses or prints the plaintext password; verifies DB and git-ignore first.
The activator has only EXECUTE on the narrowly-scoped SECURITY DEFINER
function, not direct UPDATE privileges on workspace/memory tables.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROLE = "memoryshield_activator"
CREDENTIALS = Path(__file__).resolve().parents[1] / ".phase_f_activator_credentials.json"


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    url = make_url(os.environ["TEST_DATABASE_URL"])
    if (url.database, url.host, url.port, url.username) not in {
        ("memoryshield_test", "localhost", 5434, "memoryshield"),
        ("memoryshield_test", "127.0.0.1", 5434, "memoryshield"),
    }:
        raise RuntimeError("ISOLATED_ADMIN_DATABASE_REQUIRED")
    if CREDENTIALS.exists():
        raise RuntimeError("ACTIVATOR_CREDENTIALS_ALREADY_EXIST")
    if subprocess.run(
        ["git", "check-ignore", "-q", str(CREDENTIALS)],
        cwd=CREDENTIALS.parent, check=False,
    ).returncode != 0:
        raise RuntimeError("ACTIVATOR_CREDENTIALS_NOT_GIT_IGNORED")
    password = secrets.token_urlsafe(42)
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            if (conn.scalar(text("SELECT current_database()")) != "memoryshield_test"
                or conn.scalar(text("SELECT current_user")) != "memoryshield"
                or not conn.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname=current_user"))):
                raise RuntimeError("WRONG_ADMINISTRATOR")
            if conn.scalar(text("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=:r)"), {"r": ROLE}):
                raise RuntimeError("ACTIVATOR_ROLE_ALREADY_EXISTS")
            if not conn.scalar(text("SELECT to_regprocedure('public.memoryshield_f6_activate(text,text,text,text,integer,text)') IS NOT NULL")):
                raise RuntimeError("F6_MIGRATION_REQUIRED")
            # Password is a parameter to avoid SQL interpolation.
            conn.exec_driver_sql(f"CREATE ROLE {ROLE} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
            conn.execute(text("SELECT pg_catalog.set_config('application_name','memoryshield-f6-provision',true)"))
            # PostgreSQL ALTER ROLE PASSWORD cannot bind a parameter; quote using
            # SQLAlchemy's PostgreSQL dialect literal quoting, not naive concat.
            from psycopg import sql
            raw = conn.connection.driver_connection
            with raw.cursor() as cur:
                cur.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(ROLE), sql.Literal(password)))
            conn.exec_driver_sql(f"GRANT CONNECT ON DATABASE memoryshield_test TO {ROLE}")
            conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {ROLE}")
            conn.exec_driver_sql(
                f"GRANT EXECUTE ON FUNCTION public.memoryshield_f6_activate(text,text,text,text,integer,text) TO {ROLE}"
            )
        # Never write the secret before the role successfully commits.
        fd = os.open(CREDENTIALS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"role_name": ROLE, "password": password}, fh)
        print("PASS: Restricted F6 activator created; local secret mode 600")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
