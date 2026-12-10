"""Live C7 acceptance using real restricted PostgreSQL agent logins."""

from __future__ import annotations

import json
import os
import secrets
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    urls = [make_url(os.environ[n]) for n in ("DATABASE_URL", "TEST_DATABASE_URL")]
    if any(u.database != "memoryshield_test" or u.port != 5434 for u in urls):
        raise RuntimeError("UNSAFE_DATABASE_TARGET")
    root = Path(__file__).resolve().parents[1]
    creds = json.loads((root / ".phase_f_agent_credentials.json").read_text())["roles"]
    tag, ids = uuid4().hex[:12], {a: str(uuid4()) for a in ("agent_a", "agent_b")}
    keys = {a: f"c7-{a}-{tag}" for a in ids}
    tokens = {a: secrets.token_urlsafe(32) for a in ids}
    roles = {a: f"memoryshield_agent_{a}" for a in ids}
    os.environ["MEMORYSHIELD_AGENT_CREDENTIALS_JSON"] = json.dumps(
        [
            {
                "agent_id": a,
                "token_sha256": sha256(tokens[a].encode()).hexdigest(),
                "workspace_keys": [keys[a]],
            }
            for a in ids
        ]
    )
    os.environ["MEMORYSHIELD_AGENT_DATABASE_URLS_JSON"] = json.dumps(
        [
            {
                "agent_id": a,
                "role_name": roles[a],
                "database_url": URL.create(
                    "postgresql+psycopg",
                    username=roles[a],
                    password=creds[roles[a]],
                    host="localhost",
                    port=5434,
                    database="memoryshield_test",
                ).render_as_string(hide_password=False),
            }
            for a in ids
        ]
    )
    admin = create_engine(urls[1])
    try:
        with admin.begin() as conn:
            assert conn.scalar(text("SELECT current_database()")) == "memoryshield_test"
            for a, workspace_id in ids.items():
                conn.execute(
                    text(
                        "INSERT INTO memory_workspaces (id,workspace_key,revision,created_at) VALUES (:id,:key,0,CURRENT_TIMESTAMP)"
                    ),
                    {"id": workspace_id, "key": keys[a]},
                )
                conn.execute(
                    text(
                        "INSERT INTO memory_agent_workspace_grants (role_name,workspace_id) VALUES (:role,:id)"
                    ),
                    {"role": roles[a], "id": workspace_id},
                )
        from fastapi.testclient import TestClient

        app = import_module("app.main").app

        headers = {a: {"Authorization": f"Bearer {tokens[a]}"} for a in ids}
        with TestClient(app) as client:
            results = {
                a: client.post(
                    "/api/memory/retrieve",
                    headers=headers[a],
                    json={"workspace_key": keys[a], "run_id": a, "query": "empty"},
                )
                for a in ids
            }
            assert all(r.status_code == 200 for r in results.values())
            assert (
                client.post(
                    "/api/memory/retrieve",
                    headers=headers["agent_a"],
                    json={
                        "workspace_key": keys["agent_b"],
                        "run_id": "cross",
                        "query": "empty",
                    },
                ).status_code
                == 403
            )
            assert (
                client.post(
                    "/api/memory/retrieve",
                    json={
                        "workspace_key": keys["agent_a"],
                        "run_id": "none",
                        "query": "empty",
                    },
                ).status_code
                == 401
            )
            for a, result in results.items():
                assert (
                    client.post(
                        "/api/memory/decisions",
                        headers=headers[a],
                        json={
                            "workspace_key": keys[a],
                            "run_id": a,
                            "retrieval_event_id": result.json()["retrieval_event_id"],
                            "output": "empty",
                        },
                    ).status_code
                    == 201
                )
        for a, other in (("agent_a", "agent_b"), ("agent_b", "agent_a")):
            url = next(
                x["database_url"]
                for x in json.loads(os.environ["MEMORYSHIELD_AGENT_DATABASE_URLS_JSON"])
                if x["agent_id"] == a
            )
            with create_engine(url).connect() as conn:
                assert conn.scalar(text("SELECT current_user")) == roles[a]
                assert (
                    conn.scalar(
                        text("SELECT count(*) FROM memory_workspaces WHERE id=:id"),
                        {"id": ids[other]},
                    )
                    == 0
                )
        print("PASS: restricted A/B live HTTP isolation")
    finally:
        # Historical retrieval and decision evidence is append-only.
        # Retain it, along with its workspace, for audit integrity.
        # Revoke only the temporary agent-to-workspace authorization.
        try:
            if ids:
                with admin.begin() as conn:
                    conn.execute(
                        text(
                            "DELETE FROM memory_agent_workspace_grants "
                            "WHERE workspace_id = ANY(:ids)"
                        ),
                        {"ids": list(ids.values())},
                    )
                print("PASS: Temporary workspace grants revoked")
        finally:
            admin.dispose()


if __name__ == "__main__":
    main()
