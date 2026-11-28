"""B2.5.1 PostgreSQL integration tests for agent decision provenance."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database.models import AgentDecision
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
    WorkspaceContext,
    WorkspaceNotFoundError,
)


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


def make_retrieval(db, run_id="agent-run-001"):
    gateway = MemoryGateway(db)
    ctx = gateway.get_or_create_workspace(f"decision-{uuid4()}")

    retrieval = gateway.retrieve_with_provenance(
        ctx,
        run_id=run_id,
        query="Find active supplier memory",
    )

    return gateway, ctx, retrieval


@pytest.mark.integration
def test_decision_links_to_retrieval_event(db):
    gateway, ctx, retrieval = make_retrieval(db)

    decision = gateway.record_agent_decision(
        ctx,
        run_id="agent-run-001",
        retrieval_event_id=retrieval.retrieval_event_id,
        output="Supplier information requires verification.",
    )

    assert decision.id is not None
    assert decision.run_id == retrieval.run_id
    assert decision.retrieval_event_id == retrieval.retrieval_event_id
    assert db.get(AgentDecision, decision.id) is not None


@pytest.mark.integration
def test_cross_workspace_retrieval_is_rejected(db):
    gateway, _, first_retrieval = make_retrieval(db)
    _, second_ctx, _ = make_retrieval(db)

    with pytest.raises(CrossWorkspaceError):
        gateway.record_agent_decision(
            second_ctx,
            run_id="agent-run-001",
            retrieval_event_id=first_retrieval.retrieval_event_id,
            output="Unauthorized cross-workspace decision",
        )


@pytest.mark.integration
def test_mismatched_run_id_is_rejected(db):
    gateway, ctx, retrieval = make_retrieval(db)

    with pytest.raises(ValueError, match="run ID"):
        gateway.record_agent_decision(
            ctx,
            run_id="different-agent-run",
            retrieval_event_id=retrieval.retrieval_event_id,
            output="Should not be recorded.",
        )


@pytest.mark.integration
def test_invalid_decision_output_is_rejected(db):
    gateway, ctx, retrieval = make_retrieval(db)

    for output in ("", "   ", "x" * 16385):
        with pytest.raises(ValueError):
            gateway.record_agent_decision(
                ctx,
                run_id="agent-run-001",
                retrieval_event_id=retrieval.retrieval_event_id,
                output=output,
            )


@pytest.mark.integration
def test_forged_workspace_context_is_rejected(db):
    gateway, ctx, retrieval = make_retrieval(db)

    forged = WorkspaceContext(
        workspace_key="incorrect-workspace",
        workspace_id=ctx.workspace_id,
    )

    with pytest.raises(WorkspaceNotFoundError):
        gateway.record_agent_decision(
            forged,
            run_id="agent-run-001",
            retrieval_event_id=retrieval.retrieval_event_id,
            output="Unauthorized decision",
        )


@pytest.mark.integration
def test_decision_cannot_be_rewritten(db):
    gateway, ctx, retrieval = make_retrieval(db)

    decision = gateway.record_agent_decision(
        ctx,
        run_id="agent-run-001",
        retrieval_event_id=retrieval.retrieval_event_id,
        output="Original decision",
    )

    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("""
                UPDATE agent_decisions
                SET output = :new_output
                WHERE id = :decision_id
            """),
            {
                "new_output": "Tampered decision",
                "decision_id": decision.id,
            },
        )


@pytest.mark.integration
def test_failed_transaction_rolls_back_decision(db):
    gateway, ctx, retrieval = make_retrieval(db)

    decision_id = None

    with pytest.raises(RuntimeError, match="simulated failure"), db.begin_nested():
        decision = gateway.record_agent_decision(
            ctx,
            run_id="agent-run-001",
            retrieval_event_id=retrieval.retrieval_event_id,
            output="Temporary decision",
        )
        decision_id = decision.id
        raise RuntimeError("simulated failure")

    assert decision_id is not None
    assert db.get(AgentDecision, decision_id) is None
