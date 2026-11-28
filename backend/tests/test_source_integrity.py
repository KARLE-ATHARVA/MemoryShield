"""B3.3 PostgreSQL tests for source integrity and provenance."""

import os
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import (
    Source,
)
from app.ingestion.integrity import SourceIntegrityVerifier
from app.ingestion.service import SupplierIngestionService
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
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


def setup_document(db):
    ctx = MemoryGateway(db).get_or_create_workspace(f"integrity-{uuid4()}")

    content = FIXTURE.read_bytes()

    result = SupplierIngestionService(db).ingest(
        ctx,
        "acme_legitimate.txt",
        content,
    )

    return ctx, content, result


@pytest.mark.integration
def test_original_document_passes_integrity_verification(db):
    ctx, content, result = setup_document(db)

    report = SourceIntegrityVerifier(db).verify(
        ctx,
        result.source_id,
        content,
    )

    assert report.verified is True
    assert report.content_matches is True
    assert report.claims_match is True
    assert report.expected_sha256 == sha256(content).hexdigest()
    assert report.computed_sha256 == report.expected_sha256
    assert set(report.matched_version_ids) == set(result.claim_version_ids)
    assert report.missing_or_mismatched_fields == ()


@pytest.mark.integration
def test_modified_bank_account_fails_hash_verification(db):
    ctx, content, result = setup_document(db)

    modified = content.replace(
        b"bank_account: 123456",
        b"bank_account: 999999",
    )

    report = SourceIntegrityVerifier(db).verify(
        ctx,
        result.source_id,
        modified,
    )

    assert report.verified is False
    assert report.content_matches is False
    assert report.claims_match is False
    assert report.matched_version_ids == ()


@pytest.mark.integration
def test_cross_workspace_source_verification_is_rejected(db):
    _, content, result = setup_document(db)

    second = MemoryGateway(db).get_or_create_workspace(f"other-{uuid4()}")

    with pytest.raises(CrossWorkspaceError):
        SourceIntegrityVerifier(db).verify(
            second,
            result.source_id,
            content,
        )


@pytest.mark.integration
def test_forged_workspace_context_is_rejected(db):
    ctx, content, result = setup_document(db)

    forged = WorkspaceContext(
        workspace_key="incorrect-workspace",
        workspace_id=ctx.workspace_id,
    )

    with pytest.raises(WorkspaceNotFoundError):
        SourceIntegrityVerifier(db).verify(
            forged,
            result.source_id,
            content,
        )


@pytest.mark.integration
def test_registered_source_without_claims_fails_verification(db):
    gateway = MemoryGateway(db)
    ctx = gateway.get_or_create_workspace(f"unlinked-source-{uuid4()}")

    content = FIXTURE.read_bytes()

    source = gateway.register_source(
        ctx,
        filename="unlinked.txt",
        source_type="document",
        content=content,
    )

    report = SourceIntegrityVerifier(db).verify(
        ctx,
        source.id,
        content,
    )

    assert report.content_matches is True
    assert report.claims_match is False
    assert report.verified is False
    assert set(report.missing_or_mismatched_fields) == {
        "supplier_name",
        "bank_account",
        "address",
    }
    assert report.matched_version_ids == ()


@pytest.mark.integration
def test_verification_does_not_promote_source_trust(db):
    ctx, content, result = setup_document(db)

    source = db.get(Source, result.source_id)

    assert source.trust_status == "unverified"

    report = SourceIntegrityVerifier(db).verify(
        ctx,
        result.source_id,
        content,
    )

    assert report.verified is True

    db.refresh(source)
    assert source.trust_status == "unverified"


@pytest.mark.integration
def test_unregistered_source_id_is_rejected(db):
    ctx, content, _ = setup_document(db)

    with pytest.raises(CrossWorkspaceError):
        SourceIntegrityVerifier(db).verify(
            ctx,
            str(uuid4()),
            content,
        )
