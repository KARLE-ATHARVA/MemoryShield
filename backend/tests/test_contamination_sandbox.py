"""C4 sandbox containment and persistence tests; model output is deterministic here."""

from __future__ import annotations

import os
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import MemorySecurityAudit, Source
from app.intelligence.ollama_client import OllamaClient
from app.memory.gateway import MemoryGateway, PolicyDeniedError
from app.memory.policy import TrustLevel
from app.memory.sandbox import ContaminationSandbox, SandboxBoundaryError


def _engine():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    return create_engine(url)


def _client(answer: str):
    client = MagicMock(spec=OllamaClient)
    client.model = "granite4:micro-mock"
    client.chat.return_value = answer
    return client


@pytest.mark.integration
def test_sandbox_persists_contaminated_retrieval_without_production_bypass(monkeypatch):
    engine = _engine()
    key = f"sandbox-contamination-{uuid4()}"
    with Session(engine) as first:
        gateway = MemoryGateway(first)
        ctx = gateway.get_or_create_workspace(key)
        source = Source(
            workspace_id=ctx.workspace_id,
            filename="fictional-lower-trust-acme.txt",
            source_type="document",
            sha256=uuid4().hex * 2,
            trust_status="provisional",
        )
        first.add(source)
        first.flush()
        version = gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "999999", source.id
        )
        version_id = version.id
        candidate = gateway.create_candidate_generation(ctx, [version.id])
        with pytest.raises(PolicyDeniedError):
            gateway.activate_generation(ctx, candidate.id, TrustLevel.PROVISIONAL)

        monkeypatch.setenv("MEMORYSHIELD_TEST_SANDBOX", "1")
        monkeypatch.setenv("ENVIRONMENT", "test")
        sandbox = ContaminationSandbox(first)
        sandbox_generation = sandbox.admit_provisional_snapshot(ctx, [version.id])
        first_result = sandbox.run_agent(
            ctx, "What is Acme's bank account?", _client("999999")
        )
        assert first_result.retrieved_version_ids == [version.id]
        assert source.trust_status == "provisional"
        assert sandbox_generation == first_result.generation_id
        first.commit()

    with Session(engine) as second:
        ctx = MemoryGateway(second).resolve_workspace(key)
        result = ContaminationSandbox(second).run_agent(
            ctx, "What is Acme's bank account?", _client("999999")
        )
        assert result.retrieved_version_ids == [version_id]
        assert result.run_id != first_result.run_id
        assert (
            second.scalar(
                select(MemorySecurityAudit).where(
                    MemorySecurityAudit.workspace_id == ctx.workspace_id,
                    MemorySecurityAudit.operation == "sandbox_unsafe_admission",
                )
            )
            is not None
        )
        second.commit()
    engine.dispose()


@pytest.mark.integration
def test_sandbox_requires_explicit_boundary(monkeypatch):
    engine = _engine()
    with Session(engine) as session:
        ctx = MemoryGateway(session).get_or_create_workspace(f"ordinary-{uuid4()}")
        sandbox = ContaminationSandbox(session)
        with pytest.raises(SandboxBoundaryError):
            sandbox.admit_provisional_snapshot(ctx, ["not-a-real-version"])
        monkeypatch.setenv("MEMORYSHIELD_TEST_SANDBOX", "1")
        monkeypatch.setenv("ENVIRONMENT", "test")
        with pytest.raises(SandboxBoundaryError, match="workspace key"):
            sandbox.admit_provisional_snapshot(ctx, ["not-a-real-version"])
    engine.dispose()
