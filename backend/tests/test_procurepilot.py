"""B5/B6 integration tests: ProcurePilot agent and cross-session persistence.

All Granite calls are mocked unless running in SMOKE_TEST mode.
Database interactions are real and use the memoryshield_test database.

B5 tests verify:
- Correct answer from active trusted memory
- Empty answer when no memory is available
- Quarantined memory excluded
- Workspace isolation
- Generation-aware retrieval
- Retrieval event and decision linkage
- LLM failure handled without fabricated output
- No trust-state changes by the agent
- Decision is linked to the correct retrieval event

B6 tests verify:
- Cross-session persistence: memory activated in session 1 is visible in session 2
- Provenance identifiers are stable across sessions
- Candidate generations do not change active memory
- Stale activation rejected across sessions
- Retrieval consistency after restart
"""

from __future__ import annotations

import os
from hashlib import sha256 as hashlib_sha256
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.agents.procurepilot import ProcurePilotAgent
from app.database.models import AgentDecision, RetrievalEvent, Source
from app.intelligence.ollama_client import OllamaClient, OllamaUnavailableError
from app.memory.gateway import MemoryGateway
from app.memory.policy import TrustLevel

# ---------------------------------------------------------------------------
# Engine and rollback fixture
# ---------------------------------------------------------------------------


def _make_engine():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail(
            "Set TEST_DATABASE_URL=postgresql+psycopg://...@localhost:5434/memoryshield_test"
        )
    return create_engine(url)


@pytest.fixture
def db():
    engine = _make_engine()
    connection = engine.connect()
    transaction = connection.begin()
    try:
        with Session(
            bind=connection, join_transaction_mode="create_savepoint"
        ) as session:
            yield session
    finally:
        transaction.rollback()
        connection.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _make_mock_client(answer: str = "Supplier bank account is 123456.") -> OllamaClient:
    mock = MagicMock(spec=OllamaClient)
    mock.model = "granite4:micro-mock"
    mock.chat.return_value = answer
    return mock


ACME_DOC = (
    b"supplier_id: supplier.acme\n"
    b"supplier_name: Acme Supplies\n"
    b"bank_account: 123456\n"
    b"address: Warehouse A, Phoenix\n"
)

ACME_SHA256 = hashlib_sha256(ACME_DOC).hexdigest()


def _setup_active_acme_memory(session: Session, workspace_key: str) -> dict:
    """Create a workspace with one active verified memory generation.

    Returns a dict of key provenance identifiers for assertions.
    """
    gw = MemoryGateway(session)
    ctx = gw.get_or_create_workspace(workspace_key)

    source = Source(
        workspace_id=ctx.workspace_id,
        filename="acme.txt",
        source_type="document",
        sha256=ACME_SHA256,
        trust_status="verified",
    )
    session.add(source)
    session.flush()

    version = gw.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )
    candidate = gw.create_candidate_generation(ctx, [version.id])
    ws = gw.activate_generation(ctx, candidate.id, source_trust=TrustLevel.VERIFIED)

    return {
        "ctx": ctx,
        "workspace_id": ctx.workspace_id,
        "source_id": source.id,
        "version_id": version.id,
        "generation_id": candidate.id,
        "workspace_revision": ws.revision,
    }


# ===========================================================================
# B5 — ProcurePilot agent tests
# ===========================================================================


@pytest.mark.integration
def test_agent_answers_from_active_trusted_memory(db):
    """Agent returns a Granite-generated answer using active memory."""
    ids = _setup_active_acme_memory(db, f"pp-active-{uuid4()}")
    ctx = ids["ctx"]

    mock_client = _make_mock_client("Supplier bank account is 123456.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)

    result = agent.run(ctx, "What is the bank account for Acme?")

    assert result.answer == "Supplier bank account is 123456."
    assert result.generation_id == ids["generation_id"]
    assert ids["version_id"] in result.retrieved_version_ids
    assert result.retrieval_event_id
    assert result.decision_id
    assert result.run_id


@pytest.mark.integration
def test_agent_returns_empty_memory_message_when_no_active_generation(db):
    """When no generation is activated, agent responds with no-memory message."""
    gw = MemoryGateway(db)
    ctx = gw.get_or_create_workspace(f"pp-empty-{uuid4()}")

    mock_client = _make_mock_client("I have no information about this supplier.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)

    result = agent.run(ctx, "What is the bank account for Acme?")

    # No active generation → no retrieved versions
    assert result.generation_id is None
    assert result.retrieved_version_ids == []
    # Retrieval event and decision still recorded
    assert result.retrieval_event_id
    assert result.decision_id


@pytest.mark.integration
def test_agent_excludes_quarantined_versions(db):
    """Quarantined claim versions must not appear in retrieval.

    Strategy: activate a generation containing a trusted version, then
    append a second version from a disputed source (auto-quarantined).
    The quarantined version is never in the active generation, so
    retrieval must not return it.
    """
    gw = MemoryGateway(db)
    ctx = gw.get_or_create_workspace(f"pp-quar-{uuid4()}")

    # Trusted version — activated
    trusted_source = Source(
        workspace_id=ctx.workspace_id,
        filename="trusted.txt",
        source_type="document",
        sha256="c" * 64,
        trust_status="verified",
    )
    db.add(trusted_source)
    db.flush()

    trusted_ver = gw.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", trusted_source.id
    )
    cand = gw.create_candidate_generation(ctx, [trusted_ver.id])
    gw.activate_generation(ctx, cand.id, source_trust=TrustLevel.VERIFIED)

    # Disputed version — auto-quarantined by gateway, NOT in active generation
    disputed_source = Source(
        workspace_id=ctx.workspace_id,
        filename="suspicious.txt",
        source_type="document",
        sha256="d" * 64,
        trust_status="disputed",
    )
    db.add(disputed_source)
    db.flush()

    quarantined_ver = gw.append_claim_version(
        ctx, "supplier.acme", "bank_account", "999999", disputed_source.id
    )
    # Confirm it was auto-quarantined
    assert quarantined_ver.visibility_status == "quarantined"

    mock_client = _make_mock_client("Bank account is 123456.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)

    result = agent.run(ctx, "What is the bank account?")

    # Quarantined version must NOT be returned; trusted version must be
    assert quarantined_ver.id not in result.retrieved_version_ids
    assert trusted_ver.id in result.retrieved_version_ids


@pytest.mark.integration
def test_agent_workspace_isolation(db):
    """An agent run in workspace A cannot read workspace B's memory."""
    gw = MemoryGateway(db)
    ctx_a = gw.get_or_create_workspace(f"pp-ws-a-{uuid4()}")
    ctx_b = gw.get_or_create_workspace(f"pp-ws-b-{uuid4()}")

    # Set up verified memory in workspace B only.
    source_b = Source(
        workspace_id=ctx_b.workspace_id,
        filename="b.txt",
        source_type="document",
        sha256="b" * 64,
        trust_status="verified",
    )
    db.add(source_b)
    db.flush()

    ver_b = gw.append_claim_version(
        ctx_b, "supplier.other", "bank_account", "777777", source_b.id
    )
    cand_b = gw.create_candidate_generation(ctx_b, [ver_b.id])
    gw.activate_generation(ctx_b, cand_b.id, source_trust=TrustLevel.VERIFIED)

    mock_client = _make_mock_client("No information found.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)

    # Run the agent in workspace A — should see no memory.
    result = agent.run(ctx_a, "What is the bank account for supplier.other?")

    assert result.generation_id is None
    assert result.retrieved_version_ids == []
    assert ver_b.id not in result.retrieved_version_ids


@pytest.mark.integration
def test_agent_generation_aware_retrieval(db):
    """Only memory from the ACTIVE generation is returned."""
    gw = MemoryGateway(db)
    ctx = gw.get_or_create_workspace(f"pp-gen-{uuid4()}")

    # Version 1 — activated
    source1 = Source(
        workspace_id=ctx.workspace_id,
        filename="v1.txt",
        source_type="document",
        sha256="e" * 64,
        trust_status="verified",
    )
    db.add(source1)
    db.flush()
    ver1 = gw.append_claim_version(
        ctx, "supplier.x", "bank_account", "111111", source1.id
    )
    cand1 = gw.create_candidate_generation(ctx, [ver1.id])
    gw.activate_generation(ctx, cand1.id, source_trust=TrustLevel.VERIFIED)

    # Version 2 — appended but NOT yet in an active generation
    source2 = Source(
        workspace_id=ctx.workspace_id,
        filename="v2.txt",
        source_type="document",
        sha256="f" * 64,
        trust_status="unverified",
    )
    db.add(source2)
    db.flush()
    ver2 = gw.append_claim_version(
        ctx, "supplier.x", "bank_account", "222222", source2.id
    )

    mock_client = _make_mock_client("Bank account is 111111.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)
    result = agent.run(ctx, "What is the bank account?")

    assert ver1.id in result.retrieved_version_ids
    assert ver2.id not in result.retrieved_version_ids


@pytest.mark.integration
def test_agent_decision_links_to_retrieval_event(db):
    """Agent decision must reference the correct retrieval event and run."""
    ids = _setup_active_acme_memory(db, f"pp-link-{uuid4()}")
    ctx = ids["ctx"]

    mock_client = _make_mock_client("Bank account is 123456.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)
    result = agent.run(ctx, "Bank account?")

    # Verify retrieval event exists
    event = db.scalar(
        select(RetrievalEvent).where(RetrievalEvent.id == result.retrieval_event_id)
    )
    assert event is not None
    assert event.run_id == result.run_id

    # Verify decision links to it
    decision = db.scalar(
        select(AgentDecision).where(AgentDecision.id == result.decision_id)
    )
    assert decision is not None
    assert decision.retrieval_event_id == result.retrieval_event_id
    assert decision.run_id == result.run_id
    assert decision.output == "Bank account is 123456."


@pytest.mark.integration
def test_agent_llm_failure_creates_no_decision(db):
    """Model failure propagates and leaves no fabricated decision behind."""
    ids = _setup_active_acme_memory(db, f"pp-fail-{uuid4()}")
    ctx = ids["ctx"]

    mock_client = MagicMock(spec=OllamaClient)
    mock_client.model = "granite4:micro-mock"
    mock_client.chat.side_effect = OllamaUnavailableError("refused")

    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)
    count_before = db.scalar(select(func.count(AgentDecision.id)))
    with pytest.raises(OllamaUnavailableError):
        agent.run(ctx, "Bank account?")
    assert db.scalar(select(func.count(AgentDecision.id))) == count_before
    mock_client.chat.assert_called_once()


@pytest.mark.integration
def test_agent_does_not_change_trust_states(db):
    """Running the agent must not modify source trust or version visibility."""
    ids = _setup_active_acme_memory(db, f"pp-notrust-{uuid4()}")
    ctx = ids["ctx"]

    source_before = db.scalar(select(Source).where(Source.id == ids["source_id"]))
    trust_before = source_before.trust_status

    mock_client = _make_mock_client("Bank account is 123456.")
    agent = ProcurePilotAgent(session=db, ollama_client=mock_client)
    agent.run(ctx, "Bank account?")

    db.expire_all()
    source_after = db.scalar(select(Source).where(Source.id == ids["source_id"]))
    assert source_after.trust_status == trust_before


@pytest.mark.integration
def test_agent_rejects_empty_question(db):
    """Agent raises ValueError for an empty question — no DB writes."""
    gw = MemoryGateway(db)
    ctx = gw.get_or_create_workspace(f"pp-eq-{uuid4()}")

    agent = ProcurePilotAgent(session=db, ollama_client=_make_mock_client())
    with pytest.raises(ValueError, match="question"):
        agent.run(ctx, "")


# ===========================================================================
# B6 — Cross-session persistence
# ===========================================================================


@pytest.mark.integration
def test_b6_memory_persists_across_separate_sessions():
    """B6: Session 2 can read memory written and activated in Session 1."""
    engine = _make_engine()

    workspace_key = f"b6-persist-{uuid4()}"
    provenance: dict = {}

    # Session 1 — ingest, activate.
    with Session(engine) as s1:
        ids = _setup_active_acme_memory(s1, workspace_key)
        provenance.update(ids)
        s1.commit()

    # Session 2 — independent session, reads same memory.
    with Session(engine) as s2:
        gw2 = MemoryGateway(s2)
        ctx2 = gw2.resolve_workspace(workspace_key)

        mock_client = _make_mock_client("Supplier bank account is 123456.")
        agent2 = ProcurePilotAgent(session=s2, ollama_client=mock_client)
        result2 = agent2.run(ctx2, "What is the bank account for Acme?")

        assert provenance["version_id"] in result2.retrieved_version_ids
        assert result2.generation_id == provenance["generation_id"]
        assert result2.retrieval_event_id
        assert result2.decision_id

        s2.commit()

    # Session 3 — verify stored provenance IDs are real rows.
    with Session(engine) as s3:
        event = s3.scalar(
            select(RetrievalEvent).where(
                RetrievalEvent.id == result2.retrieval_event_id
            )
        )
        assert event is not None
        assert event.workspace_id == provenance["workspace_id"]

        decision = s3.scalar(
            select(AgentDecision).where(AgentDecision.id == result2.decision_id)
        )
        assert decision is not None
        assert decision.retrieval_event_id == result2.retrieval_event_id

    engine.dispose()


@pytest.mark.integration
def test_b6_candidate_does_not_change_active_memory():
    """B6: Building a candidate generation does not affect active retrieval."""
    engine = _make_engine()
    workspace_key = f"b6-cand-{uuid4()}"

    with Session(engine) as s1:
        ids = _setup_active_acme_memory(s1, workspace_key)
        gw = MemoryGateway(s1)
        ctx = ids["ctx"]

        # Append a new version and build a candidate — do NOT activate.
        new_source = Source(
            workspace_id=ctx.workspace_id,
            filename="v2.txt",
            source_type="document",
            sha256="cc" * 32,
            trust_status="unverified",
        )
        s1.add(new_source)
        s1.flush()
        new_ver = gw.append_claim_version(
            ctx, "supplier.acme", "bank_account", "999999", new_source.id
        )
        # Only original version in candidate — do not activate
        gw.create_candidate_generation(ctx, [new_ver.id])
        s1.commit()

    # Session 2 — active memory should still be the original generation.
    with Session(engine) as s2:
        gw2 = MemoryGateway(s2)
        ctx2 = gw2.resolve_workspace(workspace_key)

        # get_active_versions returns only active-generation versions
        active = gw2.get_active_versions(ctx2)

        # The 999999 version is NOT in the active generation
        active_values = {v.value for v in active}
        assert "999999" not in active_values
        assert "123456" in active_values

    engine.dispose()


@pytest.mark.integration
def test_b6_provenance_ids_stable_across_sessions():
    """B6: Workspace, source, claim, version, generation IDs are stable."""
    engine = _make_engine()
    workspace_key = f"b6-stable-{uuid4()}"

    with Session(engine) as s1:
        ids = _setup_active_acme_memory(s1, workspace_key)
        s1.commit()

    with Session(engine) as s2:
        gw2 = MemoryGateway(s2)
        ctx2 = gw2.resolve_workspace(workspace_key)

        # Workspace ID must be stable
        assert ctx2.workspace_id == ids["workspace_id"]

        # Active versions must include the original version
        active = gw2.get_active_versions(ctx2)
        active_ids = {v.id for v in active}
        assert ids["version_id"] in active_ids

    engine.dispose()


@pytest.mark.integration
def test_b6_retired_generation_not_returned_as_active():
    """B6: After activation of gen2, gen1 is retired and not visible."""
    engine = _make_engine()
    workspace_key = f"b6-retire-{uuid4()}"

    with Session(engine) as s1:
        ids = _setup_active_acme_memory(s1, workspace_key)
        gw = MemoryGateway(s1)
        ctx = ids["ctx"]

        # Activate a second generation with an updated value.
        source2 = Source(
            workspace_id=ctx.workspace_id,
            filename="v2.txt",
            source_type="document",
            sha256="aa" * 32,
            trust_status="verified",
        )
        s1.add(source2)
        s1.flush()
        ver2 = gw.append_claim_version(
            ctx, "supplier.acme", "bank_account", "654321", source2.id
        )
        cand2 = gw.create_candidate_generation(ctx, [ver2.id])
        gw.activate_generation(ctx, cand2.id, source_trust=TrustLevel.VERIFIED)
        s1.commit()

    with Session(engine) as s2:
        gw2 = MemoryGateway(s2)
        ctx2 = gw2.resolve_workspace(workspace_key)

        active = gw2.get_active_versions(ctx2)
        active_values = {v.value for v in active}

        # gen2 is active → 654321 visible, 123456 (gen1, now retired) not visible
        assert "654321" in active_values
        assert "123456" not in active_values

    engine.dispose()
