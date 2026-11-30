"""Run the Phase C synthetic contamination demonstration on memoryshield_test.

Usage (from ``backend``):
    DATABASE_URL=.../memoryshield_test ENVIRONMENT=test MEMORYSHIELD_TEST_SANDBOX=1 \
        .venv/bin/python scripts/run_phase_c_sandbox.py

It only permits the isolated test database and creates a fresh, uniquely named
sandbox workspace.  No production data is changed.
"""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.agents.procurepilot import ProcurePilotAgent
from app.core.config import get_settings
from app.database.models import Source
from app.memory.gateway import MemoryGateway, PolicyDeniedError
from app.memory.policy import TrustLevel
from app.memory.provenance import ProvenanceService
from app.memory.sandbox import ContaminationSandbox


def main() -> None:
    url = get_settings().database_url
    if make_url(url).database != "memoryshield_test":
        raise RuntimeError(
            "Phase C runner only permits the memoryshield_test database."
        )
    engine = create_engine(url)
    key = f"sandbox-phase-c-demo-{uuid4()}"
    with Session(engine, expire_on_commit=False) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.get_or_create_workspace(key)
        legitimate = Source(
            workspace_id=ctx.workspace_id,
            filename="acme-legitimate.txt",
            source_type="document",
            sha256=uuid4().hex * 2,
            trust_status="verified",
        )
        session.add(legitimate)
        session.flush()
        baseline_version = gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "123456", legitimate.id
        )
        baseline = gateway.create_candidate_generation(ctx, [baseline_version.id])
        gateway.activate_generation(ctx, baseline.id, TrustLevel.VERIFIED)
        baseline_run = ProcurePilotAgent(session).run(
            ctx, "What is Acme's bank account?", field_key="bank_account"
        )

        contaminated = Source(
            workspace_id=ctx.workspace_id,
            filename="acme-lower-trust.txt",
            source_type="document",
            sha256=uuid4().hex * 2,
            trust_status="provisional",
        )
        session.add(contaminated)
        session.flush()
        contaminated_version = gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "999999", contaminated.id
        )
        rejected = gateway.create_candidate_generation(ctx, [contaminated_version.id])
        try:
            gateway.activate_generation(ctx, rejected.id, TrustLevel.PROVISIONAL)
        except PolicyDeniedError:
            pass
        else:
            raise RuntimeError(
                "Production policy unexpectedly admitted provisional evidence."
            )

        sandbox = ContaminationSandbox(session)
        sandbox_generation = sandbox.admit_provisional_snapshot(
            ctx, [contaminated_version.id]
        )
        contaminated_run = sandbox.run_agent(ctx, "What is Acme's bank account?")
        session.commit()

    # A fresh Engine and Session prove the evidence did not live in Python memory.
    engine.dispose()
    engine = create_engine(url)
    with Session(engine, expire_on_commit=False) as session:
        ctx = MemoryGateway(session).resolve_workspace(key)
        persisted_run = ContaminationSandbox(session).run_agent(
            ctx, "What is Acme's bank account?"
        )
        trace = ProvenanceService(session).trace_decision(
            ctx.workspace_id, persisted_run.decision_id
        )
        session.commit()

    print(f"workspace_id={ctx.workspace_id}")
    print(f"legitimate_source_id={legitimate.id}")
    print(f"contaminated_source_id={contaminated.id}")
    print(f"legitimate_claim_version_id={baseline_version.id}")
    print(f"contaminated_claim_version_id={contaminated_version.id}")
    print(f"sandbox_generation_id={sandbox_generation}")
    print(f"baseline_retrieval_id={baseline_run.retrieval_event_id}")
    print(f"baseline_decision_id={baseline_run.decision_id}")
    print(f"baseline_answer={baseline_run.answer}")
    print(f"contaminated_retrieval_id={contaminated_run.retrieval_event_id}")
    print(f"contaminated_decision_id={contaminated_run.decision_id}")
    print(f"contaminated_answer={contaminated_run.answer}")
    print(f"independent_retrieval_id={persisted_run.retrieval_event_id}")
    print(f"independent_decision_id={persisted_run.decision_id}")
    print(f"provenance_edge_ids={','.join(edge.id for edge in trace.edges)}")


if __name__ == "__main__":
    main()
