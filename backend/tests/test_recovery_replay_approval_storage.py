"""PostgreSQL security tests for replay approval evidence storage.

These tests deliberately store synthetic, INVALID signatures.
Database persistence must never imply cryptographic authorization.
"""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tests.test_recovery_replay_integration import create_recovery_scenario


@pytest.fixture
def db(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    assert url, "TEST_DATABASE_URL is required"

    parsed = make_url(url)
    assert parsed.database == "memoryshield_test"
    assert parsed.port == 5434

    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("MEMORYSHIELD_TEST_SANDBOX", "1")

    engine = create_engine(url)

    try:
        with engine.connect() as connection:
            transaction = connection.begin()

            try:
                actual = connection.execute(
                    text("SELECT current_database()")
                ).scalar_one()
                assert actual == "memoryshield_test"

                with Session(
                    bind=connection,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    yield session
            finally:
                if transaction.is_active:
                    transaction.rollback()
    finally:
        engine.dispose()


def store_approval(db, scenario, **changes):
    """Insert observational evidence, not an authorized approval."""

    fixture = scenario["impacted_fixture"]

    fields = {
        "id": str(uuid4()),
        "workspace_id": scenario["ctx"].workspace_id,
        "recovery_job_id": scenario["job"].id,
        "fixture_id": fixture.id,
        "fixture_digest": "a" * 64,
        "requester_id": "test-requester",
        "reviewer_id": "test-reviewer",
        "evidence_reference": "synthetic-test-evidence",
        "key_id": "untrusted-test-key",
        "issued_at": "2026-12-07T10:00:00+00:00",
        "expires_at": "2026-12-08T10:00:00+00:00",
        "decision": "approved",
        "signature": "NOT_A_VALID_SIGNATURE",
    }
    fields.update(changes)

    db.execute(
        text(
            """
            INSERT INTO recovery_replay_approvals (
                id, workspace_id, recovery_job_id, fixture_id,
                fixture_digest, requester_id, reviewer_id,
                evidence_reference, key_id, issued_at, expires_at,
                decision, signature
            )
            VALUES (
                :id, :workspace_id, :recovery_job_id, :fixture_id,
                :fixture_digest, :requester_id, :reviewer_id,
                :evidence_reference, :key_id, :issued_at, :expires_at,
                :decision, :signature
            )
            """
        ),
        fields,
    )
    db.flush()
    return fields["id"]


@pytest.mark.integration
def test_approval_record_is_persisted_as_non_authoritative_evidence(db):
    scenario = create_recovery_scenario(db)
    approval_id = store_approval(db, scenario)

    row = db.execute(
        text(
            "SELECT fixture_id, workspace_id, signature "
            "FROM recovery_replay_approvals WHERE id = :id"
        ),
        {"id": approval_id},
    ).one()

    assert row.fixture_id == scenario["impacted_fixture"].id
    assert row.workspace_id == scenario["ctx"].workspace_id
    assert row.signature == "NOT_A_VALID_SIGNATURE"


@pytest.mark.integration
def test_approval_rejects_foreign_workspace_and_job(db):
    scenario = create_recovery_scenario(db)

    for changes in (
        {"workspace_id": "foreign-workspace"},
        {"recovery_job_id": "foreign-job"},
    ):
        with (
            pytest.raises(
                DBAPIError,
                match="ownership mismatch",
            ),
            db.begin_nested(),
        ):
            store_approval(db, scenario, **changes)


@pytest.mark.integration
def test_approval_and_revocation_are_append_only(db):
    scenario = create_recovery_scenario(db)
    approval_id = store_approval(db, scenario)
    revocation_id = str(uuid4())

    db.execute(
        text(
            """
            INSERT INTO recovery_replay_approval_revocations (
                id, approval_id, workspace_id, revoked_by, reason
            )
            VALUES (:id, :approval_id, :workspace_id, :revoked_by, :reason)
            """
        ),
        {
            "id": revocation_id,
            "approval_id": approval_id,
            "workspace_id": scenario["ctx"].workspace_id,
            "revoked_by": "test-reviewer",
            "reason": "Synthetic test revocation",
        },
    )
    db.flush()

    statements = (
        (
            "UPDATE recovery_replay_approvals SET signature = signature WHERE id = :id",
            approval_id,
        ),
        (
            "DELETE FROM recovery_replay_approvals WHERE id = :id",
            approval_id,
        ),
        (
            "UPDATE recovery_replay_approval_revocations SET reason = reason WHERE id = :id",
            revocation_id,
        ),
        (
            "DELETE FROM recovery_replay_approval_revocations WHERE id = :id",
            revocation_id,
        ),
    )

    for sql, row_id in statements:
        with (
            pytest.raises(
                DBAPIError,
                match="immutable",
            ),
            db.begin_nested(),
        ):
            db.execute(text(sql), {"id": row_id})

    count = db.execute(
        text(
            "SELECT COUNT(*) FROM recovery_replay_approval_revocations "
            "WHERE approval_id = :id"
        ),
        {"id": approval_id},
    ).scalar_one()
    assert count == 1


@pytest.mark.integration
def test_revocation_rejects_foreign_workspace_and_duplicate(db):
    scenario = create_recovery_scenario(db)
    approval_id = store_approval(db, scenario)

    with (
        pytest.raises(
            DBAPIError,
            match="ownership mismatch",
        ),
        db.begin_nested(),
    ):
        db.execute(
            text(
                """
                INSERT INTO recovery_replay_approval_revocations (
                    id, approval_id, workspace_id, revoked_by, reason
                )
                VALUES (:id, :approval_id, :workspace_id, :revoked_by, :reason)
                """
            ),
            {
                "id": str(uuid4()),
                "approval_id": approval_id,
                "workspace_id": "foreign-workspace",
                "revoked_by": "test-reviewer",
                "reason": "Foreign workspace attempt",
            },
        )

    parameters = {
        "approval_id": approval_id,
        "workspace_id": scenario["ctx"].workspace_id,
        "revoked_by": "test-reviewer",
        "reason": "Valid synthetic revocation event",
    }

    statement = text(
        """
        INSERT INTO recovery_replay_approval_revocations (
            id, approval_id, workspace_id, revoked_by, reason
        )
        VALUES (:id, :approval_id, :workspace_id, :revoked_by, :reason)
        """
    )

    db.execute(statement, {**parameters, "id": str(uuid4())})
    db.flush()

    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(statement, {**parameters, "id": str(uuid4())})
