"""Phase C provenance integration tests using the isolated PostgreSQL database."""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import DependencyEdge, Source
from app.memory.gateway import MemoryGateway
from app.memory.policy import TrustLevel
from app.memory.provenance import ProvenanceError, ProvenanceService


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
            bind=connection, join_transaction_mode="create_savepoint"
        ) as session:
            yield session
    finally:
        transaction.rollback()
        connection.close()
        engine.dispose()


def _record_decision_chain(db: Session):
    gateway = MemoryGateway(db)
    ctx = gateway.get_or_create_workspace(f"phase-c-{uuid4()}")
    source = Source(
        workspace_id=ctx.workspace_id,
        filename="acme.txt",
        source_type="document",
        sha256=uuid4().hex * 2,
        trust_status="verified",
    )
    db.add(source)
    db.flush()
    version = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )
    generation = gateway.create_candidate_generation(ctx, [version.id])
    gateway.activate_generation(ctx, generation.id, TrustLevel.VERIFIED)
    retrieval = gateway.retrieve_with_provenance(ctx, "phase-c-run", "Bank account?")
    decision = gateway.record_agent_decision(
        ctx, "phase-c-run", retrieval.retrieval_event_id, "The account is 123456."
    )
    return ctx, source, version, generation, retrieval, decision


@pytest.mark.integration
def test_records_real_source_to_decision_provenance(db):
    ctx, source, version, generation, retrieval, decision = _record_decision_chain(db)
    edges = db.scalars(
        select(DependencyEdge).where(DependencyEdge.workspace_id == ctx.workspace_id)
    ).all()
    observed = {
        (edge.parent_type, edge.parent_id, edge.child_type, edge.child_id)
        for edge in edges
    }
    assert ("source", source.id, "claim_version", version.id) in observed
    assert ("claim_version", version.id, "generation", generation.id) in observed
    assert (
        "claim_version",
        version.id,
        "retrieval",
        retrieval.retrieval_event_id,
    ) in observed
    assert (
        "retrieval",
        retrieval.retrieval_event_id,
        "decision",
        decision.id,
    ) in observed

    trace = ProvenanceService(db).trace_decision(ctx.workspace_id, decision.id)
    assert {node.node_id for node in trace.nodes} >= {
        source.id,
        version.id,
        retrieval.retrieval_event_id,
        decision.id,
    }
    assert trace.edges
    assert trace.generation_id == generation.id
    assert version.id in trace.generation_membership_version_ids


@pytest.mark.integration
def test_provenance_rejects_cross_workspace_and_bounds_traversal(db):
    ctx, source, version, _, _, _ = _record_decision_chain(db)
    other_gateway = MemoryGateway(db)
    other = other_gateway.get_or_create_workspace(f"phase-c-other-{uuid4()}")
    service = ProvenanceService(db)

    with pytest.raises(ProvenanceError, match="workspace"):
        service.record_edge(
            other.workspace_id,
            "source",
            source.id,
            "claim_version",
            version.id,
            "extracted_from",
        )
    with pytest.raises(ValueError, match="bounds"):
        service.traverse(
            ctx.workspace_id, "source", source.id, direction="downstream", max_depth=33
        )
