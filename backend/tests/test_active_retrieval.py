"""B2.3 integration tests for active-generation retrieval."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import Source
from app.memory.gateway import (
    MemoryGateway,
    WorkspaceContext,
    WorkspaceNotFoundError,
)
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


def setup_memory(db, value="123456"):
    gateway = MemoryGateway(db)

    ctx = gateway.get_or_create_workspace(f"retrieval-{uuid4()}")

    source = Source(
        workspace_id=ctx.workspace_id,
        filename="verified-evidence.txt",
        source_type="document",
        sha256=uuid4().hex * 2,
        trust_status="verified",
    )

    db.add(source)
    db.flush()

    version = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        value,
        source.id,
    )

    return gateway, ctx, source, version


def activate(gateway, ctx, version_ids):
    candidate = gateway.create_candidate_generation(ctx, version_ids)

    gateway.activate_generation(
        ctx,
        candidate.id,
        source_trust=TrustLevel.VERIFIED,
    )

    return candidate


@pytest.mark.integration
def test_no_active_generation_returns_empty(db):
    gateway, ctx, _, _ = setup_memory(db)

    assert gateway.get_active_versions(ctx) == []


@pytest.mark.integration
def test_active_verified_version_is_returned(db):
    gateway, ctx, _, version = setup_memory(db)

    activate(gateway, ctx, [version.id])

    results = gateway.get_active_versions(ctx)

    assert len(results) == 1
    assert results[0].id == version.id
    assert results[0].value == "123456"


@pytest.mark.integration
def test_new_version_not_automatically_active(db):
    gateway, ctx, source, first = setup_memory(db)

    activate(gateway, ctx, [first.id])

    second = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "999999",
        source.id,
    )

    results = gateway.get_active_versions(ctx)

    assert [item.id for item in results] == [first.id]
    assert second.id not in [item.id for item in results]


@pytest.mark.integration
def test_workspace_isolation(db):
    gateway, first_ctx, _, first_version = setup_memory(db)

    _, second_ctx, _, second_version = setup_memory(db, value="888888")

    activate(gateway, first_ctx, [first_version.id])
    activate(gateway, second_ctx, [second_version.id])

    first_results = gateway.get_active_versions(first_ctx)
    second_results = gateway.get_active_versions(second_ctx)

    assert [v.id for v in first_results] == [first_version.id]
    assert [v.id for v in second_results] == [second_version.id]


@pytest.mark.integration
def test_subject_and_field_filtering(db):
    gateway, ctx, source, first = setup_memory(db)

    second = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "address",
        "Warehouse A",
        source.id,
    )

    activate(gateway, ctx, [first.id, second.id])

    results = gateway.get_active_versions(
        ctx,
        subject_key="supplier.acme",
        field_key="bank_account",
    )

    assert [v.id for v in results] == [first.id]

    assert (
        gateway.get_active_versions(
            ctx,
            subject_key="supplier.unknown",
        )
        == []
    )


@pytest.mark.integration
def test_quarantined_version_is_not_returned(db):
    gateway, ctx, _, version = setup_memory(db)

    activate(gateway, ctx, [version.id])

    version.visibility_status = "quarantined"
    db.flush()

    assert gateway.get_active_versions(ctx) == []


@pytest.mark.integration
def test_disputed_source_is_not_returned(db):
    gateway, ctx, source, version = setup_memory(db)

    activate(gateway, ctx, [version.id])

    source.trust_status = "disputed"
    db.flush()

    assert gateway.get_active_versions(ctx) == []


@pytest.mark.integration
def test_invalid_workspace_context_rejected(db):
    gateway, ctx, _, version = setup_memory(db)

    activate(gateway, ctx, [version.id])

    forged = WorkspaceContext(
        workspace_key="incorrect-workspace",
        workspace_id=ctx.workspace_id,
    )

    with pytest.raises(WorkspaceNotFoundError):
        gateway.get_active_versions(forged)
