"""Create a committed synthetic C8 replay scenario using existing integration-test logic.

Test-only. Uses deterministic stubbed model responses, not a live LLM.
Writes exclusively to isolated memoryshield_test on port 5434.
Leaves historical recovery/replay records intact and does not activate memory.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import MemoryWorkspace
from app.recovery.replay import CandidateReplayExecutor
from app.recovery.replay_preflight import assess_replay_preflight
from app.recovery.verification import RecoveryVerificationService


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    url = make_url(os.environ["TEST_DATABASE_URL"])
    if (url.database, url.host, url.port, url.username) not in {
        ("memoryshield_test", "localhost", 5434, "memoryshield"),
        ("memoryshield_test", "127.0.0.1", 5434, "memoryshield"),
    }:
        raise RuntimeError("ISOLATED_TEST_ADMIN_DATABASE_REQUIRED")
    if make_url(os.environ["DATABASE_URL"]).database != "memoryshield_test":
        raise RuntimeError("DATABASE_URL_MUST_BE_TEST_DATABASE")

    test_file = Path(__file__).resolve().parents[1] / "tests" / "test_recovery_replay_integration.py"
    if not test_file.is_file():
        raise RuntimeError("EXISTING_REPLAY_INTEGRATION_TEST_REQUIRED")

    # Reuse the repository's already-passing full scenario construction,
    # instead of adding fake replay rows to the database.
    spec = importlib.util.spec_from_file_location("c8_replay_existing_fixture", test_file)
    if spec is None or spec.loader is None:
        raise RuntimeError("CANNOT_LOAD_TEST_SCENARIO")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    engine = create_engine(url, pool_pre_ping=True)
    try:
        with Session(engine) as session:
            assert session.scalar(text("SELECT current_database()")) == "memoryshield_test"
            assert session.scalar(text("SELECT current_user")) == "memoryshield"
            assert session.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memoryshield_verifier' AND NOT rolsuper AND NOT rolbypassrls)"))

            scenario = module.create_recovery_scenario(session)
            ctx, job, candidate = scenario["ctx"], scenario["job"], scenario["candidate"]
            client = module.make_mock_granite()
            executor = CandidateReplayExecutor(session, ollama_client=client)
            impacted = executor.execute_fixture(ctx, job.id, scenario["impacted_fixture"].id)
            benign = executor.execute_fixture(ctx, job.id, scenario["benign_fixture"].id)
            if impacted.outcome != "passed" or benign.outcome != "passed":
                raise RuntimeError("SYNTHETIC_REPLAY_DID_NOT_PASS")
            if client.chat.call_count != 2:
                raise RuntimeError("EXPECTED_TWO_REPLAY_TASK_EXECUTIONS")

            workspace = session.get(MemoryWorkspace, ctx.workspace_id)
            assert workspace is not None
            assert workspace.active_generation_id == scenario["active_id"]
            assert candidate.state == "candidate"
            fingerprint = RecoveryVerificationService(session).fingerprint(
                ctx, job, candidate, workspace
            )
            preflight = assess_replay_preflight(
                workspace_id=ctx.workspace_id,
                recovery_job_id=job.id,
                candidate_generation_id=candidate.id,
                candidate_fingerprint=fingerprint,
                fixtures=[scenario["impacted_fixture"], scenario["benign_fixture"]],
                results=[impacted, benign],
            )
            if not preflight.complete:
                raise RuntimeError(f"PREFLIGHT_FAILED: {preflight.reasons}")

            # Restrict the verifier to this test workspace using C7's RLS mapping.
            # Does not grant it access to production or unrelated workspaces.
            session.execute(text("""
                INSERT INTO public.memory_agent_workspace_grants (role_name, workspace_id)
                VALUES ('memoryshield_verifier', :workspace_id)
                ON CONFLICT (role_name, workspace_id) DO NOTHING
            """), {"workspace_id": ctx.workspace_id})
            job_id = job.id
            workspace_key = workspace.workspace_key
            session.commit()

        print("PASS: Committed synthetic C8 replay scenario")
        print("PASS: Impacted and benign replay executed and persisted")
        print("PASS: Replay preflight complete")
        print("PASS: Active memory generation unchanged")
        print("PASS: Restricted verifier workspace grant added for this test workspace only")
        print("MODEL: deterministic test double; NOT live LLM verification")
        print(f"JOB_ID={job_id}")
        print(f"WORKSPACE_KEY={workspace_key}")
        print("NEXT: python -m scripts.c8_acceptance inspect --job " + job_id)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
