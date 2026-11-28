"""B3.2 integration tests for persistent supplier ingestion."""

import os
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import (
    Claim,
    ClaimVersion,
    Source,
)
from app.ingestion.service import SupplierIngestionService
from app.ingestion.supplier_parser import SupplierDocumentError
from app.memory.gateway import (
    WorkspaceContext,
    WorkspaceNotFoundError,
)

FIXTURE = Path(__file__).parent / "fixtures" / "suppliers" / "acme_legitimate.txt"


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


def make_workspace(db):
    from app.memory.gateway import MemoryGateway

    gateway = MemoryGateway(db)
    return gateway.get_or_create_workspace(f"ingestion-{uuid4()}")


@pytest.mark.integration
def test_document_creates_source_and_three_claim_versions(db):
    ctx = make_workspace(db)
    service = SupplierIngestionService(db)

    result = service.ingest(
        ctx,
        "acme_legitimate.txt",
        FIXTURE.read_bytes(),
    )

    assert result.workspace_id == ctx.workspace_id
    assert result.supplier_id == "supplier.acme"
    assert result.newly_created_versions == 3
    assert len(result.claim_version_ids) == 3

    source = db.get(Source, result.source_id)

    assert source is not None
    assert source.workspace_id == ctx.workspace_id
    assert source.source_type == "document"
    assert source.trust_status == "unverified"

    versions = [db.get(ClaimVersion, vid) for vid in result.claim_version_ids]

    assert all(version is not None for version in versions)
    assert all(version.source_id == result.source_id for version in versions)


@pytest.mark.integration
def test_claim_values_match_document(db):
    ctx = make_workspace(db)
    result = SupplierIngestionService(db).ingest(
        ctx,
        "acme_legitimate.txt",
        FIXTURE.read_bytes(),
    )

    values = {}

    for version_id in result.claim_version_ids:
        version = db.get(ClaimVersion, version_id)
        claim = db.get(Claim, version.claim_id)

        assert claim.workspace_id == ctx.workspace_id
        assert claim.subject_key == "supplier.acme"

        values[claim.field_key] = version.value

    assert values == {
        "supplier_name": "Acme Supplies",
        "bank_account": "123456",
        "address": "Warehouse A, Phoenix",
    }


@pytest.mark.integration
def test_identical_document_is_idempotent(db):
    ctx = make_workspace(db)
    service = SupplierIngestionService(db)
    content = FIXTURE.read_bytes()

    first = service.ingest(ctx, "first.txt", content)
    second = service.ingest(ctx, "second.txt", content)

    assert first.source_id == second.source_id
    assert first.claim_version_ids == second.claim_version_ids
    assert first.newly_created_versions == 3
    assert second.newly_created_versions == 0


@pytest.mark.integration
def test_updated_document_creates_new_evidence(db):
    ctx = make_workspace(db)
    service = SupplierIngestionService(db)

    original = service.ingest(
        ctx,
        "original.txt",
        FIXTURE.read_bytes(),
    )

    modified = FIXTURE.read_bytes().replace(
        b"bank_account: 123456",
        b"bank_account: 999999",
    )

    updated = service.ingest(
        ctx,
        "updated.txt",
        modified,
    )

    assert original.source_id != updated.source_id
    assert updated.newly_created_versions == 3

    bank_versions = db.scalars(
        select(ClaimVersion)
        .join(Claim, Claim.id == ClaimVersion.claim_id)
        .where(
            Claim.workspace_id == ctx.workspace_id,
            Claim.subject_key == "supplier.acme",
            Claim.field_key == "bank_account",
        )
        .order_by(ClaimVersion.version_number)
    ).all()

    assert [v.value for v in bank_versions] == [
        "123456",
        "999999",
    ]
    assert [v.version_number for v in bank_versions] == [
        1,
        2,
    ]


@pytest.mark.integration
def test_same_document_is_isolated_between_workspaces(db):
    first_ctx = make_workspace(db)
    second_ctx = make_workspace(db)

    service = SupplierIngestionService(db)
    content = FIXTURE.read_bytes()

    first = service.ingest(first_ctx, "acme.txt", content)
    second = service.ingest(second_ctx, "acme.txt", content)

    assert first.source_id != second.source_id
    assert set(first.claim_version_ids).isdisjoint(second.claim_version_ids)

    assert db.get(Source, first.source_id).workspace_id == (first_ctx.workspace_id)

    assert db.get(Source, second.source_id).workspace_id == (second_ctx.workspace_id)


@pytest.mark.integration
def test_invalid_workspace_context_is_rejected(db):
    ctx = make_workspace(db)

    forged = WorkspaceContext(
        workspace_key="wrong-workspace",
        workspace_id=ctx.workspace_id,
    )

    with pytest.raises(WorkspaceNotFoundError):
        SupplierIngestionService(db).ingest(
            forged,
            "acme.txt",
            FIXTURE.read_bytes(),
        )


@pytest.mark.integration
def test_invalid_document_creates_no_source(db):
    ctx = make_workspace(db)

    invalid = b"supplier_id: supplier.acme\nbank_account: invalid\n"

    with pytest.raises(SupplierDocumentError):
        SupplierIngestionService(db).ingest(
            ctx,
            "invalid.txt",
            invalid,
        )

    source_count = db.scalar(
        select(func.count())
        .select_from(Source)
        .where(Source.workspace_id == ctx.workspace_id)
    )

    assert source_count == 0


@pytest.mark.integration
def test_transaction_rollback_removes_ingested_evidence(db):
    ctx = make_workspace(db)
    source_id = None

    with pytest.raises(RuntimeError, match="simulated failure"), db.begin_nested():
        result = SupplierIngestionService(db).ingest(
            ctx,
            "acme.txt",
            FIXTURE.read_bytes(),
        )

        source_id = result.source_id

        raise RuntimeError("simulated failure")

    assert source_id is not None
    assert db.get(Source, source_id) is None

    source_count = db.scalar(
        select(func.count())
        .select_from(Source)
        .where(Source.workspace_id == ctx.workspace_id)
    )

    assert source_count == 0
