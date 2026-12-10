"""Configure and launch a local, restricted Step 4 demo agent."""

import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".step4_demo_agent.json"
TOKEN = ROOT / ".step4_demo_token"
WORKSPACE = "sandbox-phase-f-replay-31648042-0bbd-4e3d-b375-49362daf4726"
ROLE = "memoryshield_agent_agent_a"


def target():
    url = make_url(os.environ["TEST_DATABASE_URL"])
    if (
        os.environ.get("ENVIRONMENT") != "test"
        or url.database != "memoryshield_test"
        or url.host not in ("localhost", "127.0.0.1")
        or url.port != 5434
    ):
        raise RuntimeError("Local test database required")
    return url


def prepare():
    url = target()
    if CONFIG.exists() or TOKEN.exists():
        raise RuntimeError("Demo credentials already exist")
    password = json.loads((ROOT / ".phase_f_agent_credentials.json").read_text())[
        "roles"
    ][ROLE]
    restricted = url.set(username=ROLE, password=password)
    with create_engine(restricted).connect() as conn:
        row = conn.execute(
            text(
                "SELECT current_database(), current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user"
            )
        ).one()
        if tuple(row) != ("memoryshield_test", ROLE, False, False):
            raise RuntimeError("Restricted role identity check failed")
    token = secrets.token_urlsafe(32)
    config = {
        "auth": [
            {
                "agent_id": "agent_a",
                "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                "workspace_keys": [WORKSPACE],
            }
        ],
        "connections": [
            {
                "agent_id": "agent_a",
                "role_name": ROLE,
                "database_url": restricted.render_as_string(hide_password=False),
            }
        ],
    }
    with create_engine(url).begin() as conn:
        if conn.scalar(text("SELECT current_database()")) != "memoryshield_test":
            raise RuntimeError("Unexpected database")
        workspace_id = conn.scalar(
            text("SELECT id FROM memory_workspaces WHERE workspace_key=:key"),
            {"key": WORKSPACE},
        )
        if not workspace_id:
            raise RuntimeError("Recovery workspace missing")
        conn.execute(
            text(
                "INSERT INTO memory_agent_workspace_grants (role_name, workspace_id) VALUES (:role, :workspace) ON CONFLICT DO NOTHING"
            ),
            {"role": ROLE, "workspace": workspace_id},
        )
        for path, content in ((CONFIG, json.dumps(config)), (TOKEN, token)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as file:
                file.write(content)
    print("Restricted demo workspace grant and local credential configured.")


def serve():
    target()
    config = json.loads(CONFIG.read_text())
    os.environ["MEMORYSHIELD_AGENT_CREDENTIALS_JSON"] = json.dumps(config["auth"])
    os.environ["MEMORYSHIELD_AGENT_DATABASE_URLS_JSON"] = json.dumps(
        config["connections"]
    )
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, access_log=False)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["serve"]:
        serve()
    else:
        raise SystemExit("Use prepare or serve")
