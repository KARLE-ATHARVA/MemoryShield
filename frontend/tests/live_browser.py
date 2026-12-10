"""Read an existing restricted test workspace through FastAPI, Vite and Chrome."""

import hashlib
import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.request import urlopen

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

FRONTEND = Path(__file__).resolve().parents[1]
BACKEND = FRONTEND.parent / "backend"


def server(stack, command, env, directory, ready):
    process = subprocess.Popen(
        command, env=env, cwd=directory, stdout=subprocess.DEVNULL
    )
    stack.callback(process.wait)
    stack.callback(process.terminate)
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("Local test service could not start")
        try:
            with urlopen(ready, timeout=1) as response:
                if response.status == 200:
                    return process
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Local test service unavailable")


def main():
    url = make_url(os.environ["TEST_DATABASE_URL"])
    if (
        os.environ.get("ENVIRONMENT") != "test"
        or url.database != "memoryshield_test"
        or url.host not in {"localhost", "127.0.0.1"}
        or url.port != 5434
    ):
        raise RuntimeError("Local memoryshield_test on port 5434 required")
    role = "memoryshield_agent_agent_a"
    password = json.loads((BACKEND / ".phase_f_agent_credentials.json").read_text())[
        "roles"
    ][role]
    restricted = url.set(username=role, password=password)
    with create_engine(restricted).connect() as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        identity = connection.exec_driver_sql(
            "select current_database(),current_user"
        ).one()
        if tuple(identity) != ("memoryshield_test", role):
            raise RuntimeError("Unexpected database identity")
        workspace, retrieval_id = connection.execute(
            text("""
            SELECT w.workspace_key,e.id FROM memory_workspaces w
            LEFT JOIN retrieval_events e ON e.workspace_id=w.id
            WHERE w.workspace_key = 'sandbox-phase-f-replay-31648042-0bbd-4e3d-b375-49362daf4726'
            ORDER BY e.id NULLS LAST LIMIT 1
        """)
        ).one_or_none() or (None, None)
        if not workspace:
            raise RuntimeError("No existing authorized workspace")
    config = json.loads((BACKEND / ".step4_demo_agent.json").read_text())
    token = (BACKEND / ".step4_demo_token").read_text()
    auth = config["auth"]
    connections = config["connections"]

    def snapshot():
        with create_engine(url).connect() as conn:
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            state = conn.execute(
                text("""
                SELECT w.active_generation_id, w.revision, j.status
                FROM memory_workspaces w JOIN recovery_jobs j
                  ON j.id='31857ccb-e011-42a7-b3f1-cd9ab3770531'
                WHERE w.workspace_key=:key
                """),
                {"key": workspace},
            ).one()
            evidence = conn.execute(
                text("""
                SELECT jsonb_build_object(
                  'approvals', (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.id), '[]'::jsonb) FROM recovery_approvals_v2 a WHERE a.recovery_job_id=j.id),
                  'verifications', (SELECT coalesce(jsonb_agg(to_jsonb(v) ORDER BY v.id), '[]'::jsonb) FROM recovery_verification_runs v WHERE v.recovery_job_id=j.id),
                  'fixtures', (SELECT coalesce(jsonb_agg(to_jsonb(f) ORDER BY f.id), '[]'::jsonb) FROM recovery_replay_fixtures f WHERE f.recovery_job_id=j.id),
                  'results', (SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.id), '[]'::jsonb) FROM recovery_replay_results r JOIN recovery_replay_fixtures f ON f.id=r.fixture_id WHERE f.recovery_job_id=j.id),
                  'audits', (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.id), '[]'::jsonb) FROM memory_security_audit a WHERE a.workspace_id=w.id),
                  'retrievals', (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY e.id), '[]'::jsonb) FROM retrieval_events e WHERE e.workspace_id=w.id),
                  'decisions', (SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]'::jsonb) FROM agent_decisions d JOIN retrieval_events e ON e.id=d.retrieval_event_id WHERE e.workspace_id=w.id)
                ) FROM memory_workspaces w JOIN recovery_jobs j ON j.id='31857ccb-e011-42a7-b3f1-cd9ab3770531' WHERE w.workspace_key=:key
            """),
                {"key": workspace},
            ).scalar_one()
            digest = hashlib.sha256(
                json.dumps(
                    evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode()
            ).hexdigest()
            return (*state, digest)

    with create_engine(url).connect() as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        recorded = conn.exec_driver_sql(
            (FRONTEND / "demo-case.sql").read_text()
        ).scalar_one()
        exported = json.loads((FRONTEND / "src/case.json").read_text())
        assert recorded == exported, "Recorded case differs from database evidence"
    before = snapshot()
    assert (
        before[0] == "9cba0c48-14c0-4527-918c-5e74db1efd16"
        and before[1] == 4
        and before[2] == "completed"
    )
    with ExitStack() as stack:
        backend_process = server(
            stack,
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--port",
                "8014",
                "--no-access-log",
            ],
            {
                **os.environ,
                "DATABASE_URL": restricted.render_as_string(hide_password=False),
                "MEMORYSHIELD_AGENT_CREDENTIALS_JSON": json.dumps(auth),
                "MEMORYSHIELD_AGENT_DATABASE_URLS_JSON": json.dumps(connections),
            },
            BACKEND,
            "http://127.0.0.1:8014/api/health",
        )
        client_env = {
            k: os.environ[k]
            for k in ("PATH", "HOME", "TMPDIR", "CHROME_PATH", "SCREENSHOT_DIR")
            if k in os.environ
        }
        server(
            stack,
            [
                "node",
                "node_modules/vite/bin/vite.js",
                "preview",
                "--strictPort",
                "--host",
                "127.0.0.1",
                "--port",
                "5174",
            ],
            {**client_env, "MEMORYSHIELD_TEST_PROXY": "1"},
            FRONTEND,
            "http://127.0.0.1:5174",
        )
        subprocess.run(
            ["node", "tests/browser.mjs"],
            check=True,
            cwd=FRONTEND,
            env={
                **client_env,
                "BROWSER_BASE_URL": "http://127.0.0.1:5174",
                "TEST_WORKSPACE": workspace,
                "TEST_AGENT_TOKEN": token,
                "TEST_RETRIEVAL": retrieval_id or "",
            },
        )
        backend_process.terminate()
        backend_process.wait()
        browser_env = {
            **client_env,
            "BROWSER_BASE_URL": "http://127.0.0.1:5174",
            "TEST_WORKSPACE": workspace,
            "TEST_AGENT_TOKEN": token,
        }
        subprocess.run(
            ["node", "tests/browser.mjs"],
            check=True,
            cwd=FRONTEND,
            env={**browser_env, "SERVICE_MODE": "offline"},
        )
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in (
                "MEMORYSHIELD_AGENT_CREDENTIALS_JSON",
                "MEMORYSHIELD_AGENT_DATABASE_URLS_JSON",
            )
        }
        unconfigured = server(
            stack,
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--port",
                "8014",
                "--no-access-log",
            ],
            {
                **clean_env,
                "DATABASE_URL": restricted.render_as_string(hide_password=False),
            },
            BACKEND,
            "http://127.0.0.1:8014/api/health",
        )
        subprocess.run(
            ["node", "tests/browser.mjs"],
            check=True,
            cwd=FRONTEND,
            env={**browser_env, "SERVICE_MODE": "unconfigured"},
        )
        unconfigured.terminate()
        unconfigured.wait()
        server(
            stack,
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--port",
                "8014",
                "--no-access-log",
            ],
            {
                **os.environ,
                "DATABASE_URL": restricted.render_as_string(hide_password=False),
                "MEMORYSHIELD_AGENT_CREDENTIALS_JSON": json.dumps(auth),
                "MEMORYSHIELD_AGENT_DATABASE_URLS_JSON": json.dumps(connections),
            },
            BACKEND,
            "http://127.0.0.1:8014/api/health",
        )
        subprocess.run(
            ["node", "tests/browser.mjs"],
            check=True,
            cwd=FRONTEND,
            env={**browser_env, "SERVICE_MODE": "restored"},
        )

    assert snapshot() == before, "Workspace evidence changed during browser testing"
    print(f"Evidence SHA-256 before and after: {before[3]}")
    print("Recovery workspace state unchanged; active revision 4.")


if __name__ == "__main__":
    main()
