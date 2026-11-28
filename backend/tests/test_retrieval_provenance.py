"""B2.4 PostgreSQL integration tests for retrieval provenance."""

import os
from dataclasses import FrozenInstanceError
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database.models import RetrievalEvent, Source
from app.memory.gateway import MemoryGateway
from app.memory.policy import TrustLevel


@pytest.fixture
def db():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")

    engine = create_engine(url)
    connection = engine.connect()
    transaction = connection.begin()

    try:
        with Session(
            bind=connection,
            join_transaction_mode="create_savepoint",
        ) as session:
            yield session
    finally:
        transaction.rollback()
        connection.close()
        engine.dispose()


def setup_memory(db):
    gateway = MemoryGateway(db)
    ctx = gateway.get_or_create_workspace(f"provenance-{uuid4()}")

    source = Source(
        workspace_id=ctx.workspace_id,
        filename="verified-evidence.txt",
        source_type="document",
        sha256=uuid4().hex * 2,
        trust_status="verified",
    )
    db.add(source)
    db.flush()

    first = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "123456",
        source.id,
    )

    second = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "address",
        "Warehouse A",
        source.id,
    )

    return gateway, ctx, source, first, second


def activate(gateway, ctx, versions):
    candidate = gateway.create_candidate_generation(
        ctx, [version.id for version in versions]
    )
    gateway.activate_generation(
        ctx,
        candidate.id,
        source_trust=TrustLevel.VERIFIED,
    )
    return candidate


@pytest.mark.integration
def test_retrieval_records_exact_version_ids(db):
    gateway, ctx, _, first, second = setup_memory(db)
    candidate = activate(gateway, ctx, [first, second])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-001",
        query="Retrieve supplier details",
    )

    event = db.get(RetrievalEvent, result.retrieval_event_id)

    assert event is not None
    assert event.workspace_id == ctx.workspace_id
    assert event.generation_id == candidate.id
    assert event.run_id == "agent-run-001"
    assert event.retrieved_version_ids == [
        memory.version_id for memory in result.memories
    ]
    assert set(event.retrieved_version_ids) == {
        first.id,
        second.id,
    }


@pytest.mark.integration
def test_retrieval_snapshot_contains_evidence_identifiers(db):
    gateway, ctx, source, first, _ = setup_memory(db)
    activate(gateway, ctx, [first])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-002",
        query="Bank account",
    )

    assert len(result.memories) == 1

    memory = result.memories[0]
    assert memory.version_id == first.id
    assert memory.source_id == source.id
    assert memory.subject_key == "supplier.acme"
    assert memory.field_key == "bank_account"
    assert memory.value == "123456"
    assert memory.version_number == 1


@pytest.mark.integration
def test_unactivated_versions_are_not_logged_as_returned(db):
    gateway, ctx, _, first, second = setup_memory(db)
    activate(gateway, ctx, [first])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-003",
        query="Bank account",
    )

    event = db.get(RetrievalEvent, result.retrieval_event_id)

    assert event.retrieved_version_ids == [first.id]
    assert second.id not in event.retrieved_version_ids


@pytest.mark.integration
def test_no_active_generation_records_empty_retrieval(db):
    gateway, ctx, _, _, _ = setup_memory(db)

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-004",
        query="Find supplier",
    )

    event = db.get(RetrievalEvent, result.retrieval_event_id)

    assert result.memories == ()
    assert result.generation_id is None
    assert event.workspace_id == ctx.workspace_id
    assert event.generation_id is None
    assert event.retrieved_version_ids == []


@pytest.mark.integration
def test_disputed_source_is_not_recorded_as_returned(db):
    gateway, ctx, source, first, _ = setup_memory(db)
    activate(gateway, ctx, [first])

    source.trust_status = "disputed"
    db.flush()

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-005",
        query="Bank account",
    )

    event = db.get(RetrievalEvent, result.retrieval_event_id)
    assert result.memories == ()
    assert event.retrieved_version_ids == []


@pytest.mark.integration
def test_result_is_immutable(db):
    gateway, ctx, _, first, _ = setup_memory(db)
    activate(gateway, ctx, [first])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-006",
        query="Supplier details",
    )

    with pytest.raises(FrozenInstanceError):
        result.memories[0].value = "999999"


@pytest.mark.integration
def test_retrieval_event_rolls_back_with_transaction(db):
    gateway, ctx, _, first, _ = setup_memory(db)
    activate(gateway, ctx, [first])

    event_id = None

    with pytest.raises(RuntimeError, match="simulated failure"), db.begin_nested():
        result = gateway.retrieve_with_provenance(
            ctx,
            run_id="agent-run-007",
            query="Supplier details",
        )
        event_id = result.retrieval_event_id
        raise RuntimeError("simulated failure")

    assert event_id is not None
    assert db.get(RetrievalEvent, event_id) is None


@pytest.mark.integration
def test_retrieval_context_cannot_be_rewritten(db):
    gateway, ctx, _, first, _ = setup_memory(db)
    activate(gateway, ctx, [first])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-008",
        query="Supplier details",
    )

    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("""
                    UPDATE retrieval_events
                    SET generation_id = NULL
                    WHERE id = :event_id
                """),
            {"event_id": result.retrieval_event_id},
        )


@pytest.mark.integration
def test_invalid_run_id_is_rejected(db):
    gateway, ctx, _, _, _ = setup_memory(db)

    with pytest.raises(ValueError):
        gateway.retrieve_with_provenance(
            ctx,
            run_id="",
            query="Supplier details",
        )


@pytest.mark.integration
def test_retrieval_event_query_and_versions_match(db):
    gateway, ctx, _, first, second = setup_memory(db)
    activate(gateway, ctx, [first, second])

    result = gateway.retrieve_with_provenance(
        ctx,
        run_id="agent-run-010",
        query="Only bank account",
        field_key="bank_account",
    )

    event = db.scalar(
        select(RetrievalEvent).where(RetrievalEvent.id == result.retrieval_event_id)
    )

    assert event.query == "Only bank account"
    assert event.retrieved_version_ids == [first.id]
