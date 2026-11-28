"""B2.2 integration tests: append-only claim versioning."""

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import Claim, ClaimVersion
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
    WorkspaceContext,
    WorkspaceNotFoundError,
)


def _make_engine():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Set TEST_DATABASE_URL to memoryshield_test.")
    return create_engine(url)


@pytest.fixture
def db():
    engine = _make_engine()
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


def setup_workspace(db):
    gateway = MemoryGateway(db)
    ctx = gateway.get_or_create_workspace(f"version-{uuid4()}")
    source = gateway.register_source(
        ctx,
        "evidence.txt",
        "document",
        f"evidence-{uuid4()}".encode(),
    )
    return gateway, ctx, source


@pytest.mark.integration
def test_first_version_starts_at_one(db):
    gateway, ctx, source = setup_workspace(db)

    version = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )

    assert version.version_number == 1
    assert version.source_id == source.id
    assert version.value == "123456"
    assert version.trust_status == "unverified"


@pytest.mark.integration
def test_second_version_preserves_first(db):
    gateway, ctx, source = setup_workspace(db)

    first = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )
    second = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "999999", source.id
    )

    assert first.id != second.id
    assert first.version_number == 1
    assert second.version_number == 2
    assert first.value == "123456"
    assert second.value == "999999"
    assert first.claim_id == second.claim_id


@pytest.mark.integration
def test_different_fields_have_separate_version_sequences(db):
    gateway, ctx, source = setup_workspace(db)

    first = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )
    second = gateway.append_claim_version(
        ctx, "supplier.acme", "address", "Warehouse A", source.id
    )

    assert first.version_number == 1
    assert second.version_number == 1
    assert first.claim_id != second.claim_id


@pytest.mark.integration
def test_cross_workspace_source_is_rejected(db):
    gateway, _first_ctx, source = setup_workspace(db)
    _, second_ctx, _ = setup_workspace(db)

    with pytest.raises(CrossWorkspaceError):
        gateway.append_claim_version(
            second_ctx,
            "supplier.acme",
            "bank_account",
            "999999",
            source.id,
        )


@pytest.mark.integration
def test_forged_workspace_context_is_rejected(db):
    gateway, ctx, source = setup_workspace(db)

    forged = WorkspaceContext(
        workspace_id=ctx.workspace_id,
        workspace_key="wrong-workspace",
    )

    with pytest.raises(WorkspaceNotFoundError):
        gateway.append_claim_version(
            forged,
            "supplier.acme",
            "bank_account",
            "999999",
            source.id,
        )


@pytest.mark.integration
def test_invalid_claim_values_are_rejected(db):
    gateway, ctx, source = setup_workspace(db)

    for value in ("", "   ", "x" * 16385):
        with pytest.raises(ValueError):
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", value, source.id
            )


@pytest.mark.integration
def test_appending_does_not_activate_memory(db):
    gateway, ctx, source = setup_workspace(db)

    gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )

    from app.database.models import MemoryWorkspace

    ws = db.get(MemoryWorkspace, ctx.workspace_id)
    assert ws.active_generation_id is None
    assert ws.revision == 0


@pytest.mark.integration
def test_append_rollback_does_not_persist_new_version(db):
    gateway, ctx, source = setup_workspace(db)

    first = gateway.append_claim_version(
        ctx, "supplier.acme", "bank_account", "123456", source.id
    )

    with pytest.raises(RuntimeError, match="simulated failure"), db.begin_nested():
        gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "999999", source.id
        )
        raise RuntimeError("simulated failure")

    versions = db.scalars(
        select(ClaimVersion)
        .where(ClaimVersion.claim_id == first.claim_id)
        .order_by(ClaimVersion.version_number)
    ).all()

    assert len(versions) == 1
    assert versions[0].value == "123456"


@pytest.mark.integration
def test_concurrent_appends_have_distinct_sequential_versions():
    """Real concurrent sessions, using committed fixture data.

    These synthetic records remain in the isolated test database
    because historical evidence is append-only.
    """
    engine = _make_engine()

    try:
        with Session(engine) as session:
            gateway = MemoryGateway(session)
            ctx = gateway.get_or_create_workspace(f"concurrent-version-{uuid4()}")
            source = gateway.register_source(
                ctx,
                "concurrent.txt",
                "document",
                f"concurrent-{uuid4()}".encode(),
            )

            source_id = source.id
            session.commit()

        barrier = Barrier(2, timeout=15)

        def append(value):
            with Session(engine) as session:
                gateway = MemoryGateway(session)
                ctx = gateway.resolve_workspace(ctx_key)

                barrier.wait()

                version = gateway.append_claim_version(
                    ctx,
                    "supplier.acme",
                    "bank_account",
                    value,
                    source_id,
                )

                number = version.version_number
                session.commit()
                return number

        ctx_key = ctx.workspace_key

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(append, "123456")
            second = pool.submit(append, "999999")

            numbers = [
                first.result(timeout=30),
                second.result(timeout=30),
            ]

        assert sorted(numbers) == [1, 2]

        with Session(engine) as session:
            claim = session.scalar(
                select(Claim).where(
                    Claim.workspace_id == ctx.workspace_id,
                    Claim.subject_key == "supplier.acme",
                    Claim.field_key == "bank_account",
                )
            )
            assert claim is not None

            versions = session.scalars(
                select(ClaimVersion).where(ClaimVersion.claim_id == claim.id)
            ).all()

            assert len(versions) == 2
            assert {v.value for v in versions} == {
                "123456",
                "999999",
            }

    finally:
        engine.dispose()
