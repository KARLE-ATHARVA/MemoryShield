"""Phase F replay fingerprint and PostgreSQL immutability tests.

Tests verify:
- Persisted candidate and fixture fingerprints
- Fingerprint changes when fixture expectations or workspace state change
- PostgreSQL rejection of replay fixture updates and deletes
- PostgreSQL rejection of replay result updates and deletes
- Recovery candidate remains unactivated
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database.models import MemoryWorkspace, RecoveryReplayResult
from app.recovery.replay import CandidateReplayExecutor
from app.recovery.replay_integrity import replay_fixture_digest
from tests.test_recovery_replay_integration import create_recovery_scenario


@pytest.fixture
def db(monkeypatch):
    """Provide an isolated PostgreSQL session with outer rollback."""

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
            # Begin transaction before executing any SQL.
            transaction = connection.begin()

            try:
                actual_db = connection.execute(
                    text("SELECT current_database()")
                ).scalar_one()

                assert actual_db == "memoryshield_test"

                with Session(
                    bind=connection,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    yield session

            finally:
                # Never persist test changes.
                if transaction.is_active:
                    transaction.rollback()

    finally:
        engine.dispose()


def mock_granite():
    """Return a deterministic ProcurePilot test response."""

    client = MagicMock()
    client.model = "granite4:micro-test-double"
    client.chat.return_value = "Acme's bank account is 654321."

    return client


@pytest.mark.integration
def test_persisted_replay_fingerprints_match_candidate_and_fixture(db):
    """Stored replay fingerprints must match candidate and fixture state."""

    scenario = create_recovery_scenario(db)

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=mock_granite(),
    )

    result = executor.execute_fixture(
        scenario["ctx"],
        scenario["job"].id,
        scenario["impacted_fixture"].id,
    )

    workspace = db.get(
        MemoryWorkspace,
        scenario["ctx"].workspace_id,
    )

    expected_candidate_fingerprint = executor.verifier.fingerprint(
        scenario["ctx"],
        scenario["job"],
        scenario["candidate"],
        workspace,
    )

    expected_fixture_digest = replay_fixture_digest(scenario["impacted_fixture"])

    # Candidate and fixture fingerprints are persisted correctly.
    assert result.outcome == "passed"

    assert result.candidate_fingerprint == expected_candidate_fingerprint

    assert result.fixture_digest == expected_fixture_digest

    assert len(result.candidate_fingerprint) == 64
    assert len(result.fixture_digest) == 64

    # Passing observations are not activation authorization.
    assert result.assertions["authoritative"] is False
    assert result.verification_run_id is None

    # Verify persistence through SQLAlchemy.
    saved = db.get(RecoveryReplayResult, result.id)

    assert saved is not None

    assert saved.candidate_fingerprint == result.candidate_fingerprint

    assert saved.fixture_digest == result.fixture_digest

    # Replay must not modify the active generation.
    db.refresh(workspace)

    assert workspace.active_generation_id == scenario["active_id"]
    assert scenario["candidate"].state == "candidate"


@pytest.mark.integration
def test_fingerprint_detects_changed_fixture_and_workspace(db):
    """Fingerprints must change when relevant input state changes.

    Persisted replay fixtures are immutable. Therefore, create a separate
    non-persistent object to simulate modified fixture expectations.
    """

    scenario = create_recovery_scenario(db)

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=mock_granite(),
    )

    fixture = scenario["impacted_fixture"]

    result = executor.execute_fixture(
        scenario["ctx"],
        scenario["job"].id,
        fixture.id,
    )

    original_fixture_digest = result.fixture_digest
    original_candidate_fingerprint = result.candidate_fingerprint

    # ---------------------------------------------------------------
    # 1. Detect hypothetical changes to fixture expectations.
    # ---------------------------------------------------------------

    modified_expectations = {
        **fixture.expected,
        "expected_answer": "Acme's bank account is 000000.",
    }

    # Use a separate object rather than editing the persisted ORM row.
    modified_fixture = SimpleNamespace(
        id=fixture.id,
        workspace_id=fixture.workspace_id,
        recovery_job_id=fixture.recovery_job_id,
        original_retrieval_id=fixture.original_retrieval_id,
        kind=fixture.kind,
        question=fixture.question,
        task_filters=fixture.task_filters,
        expected=modified_expectations,
        review_evidence=fixture.review_evidence,
    )

    changed_fixture_digest = replay_fixture_digest(modified_fixture)

    assert changed_fixture_digest != original_fixture_digest

    # Original fixture remains unchanged.
    assert replay_fixture_digest(fixture) == original_fixture_digest

    # ---------------------------------------------------------------
    # 2. Detect changed workspace revision.
    # ---------------------------------------------------------------

    workspace = db.get(
        MemoryWorkspace,
        scenario["ctx"].workspace_id,
    )

    original_revision = workspace.revision

    # Only change workspace state inside the rolled-back test.
    workspace.revision += 1
    db.flush()

    changed_candidate_fingerprint = executor.verifier.fingerprint(
        scenario["ctx"],
        scenario["job"],
        scenario["candidate"],
        workspace,
    )

    assert workspace.revision == original_revision + 1

    assert changed_candidate_fingerprint != original_candidate_fingerprint

    # ---------------------------------------------------------------
    # 3. Persisted replay fingerprints must not change.
    # ---------------------------------------------------------------

    assert result.fixture_digest == original_fixture_digest

    assert result.candidate_fingerprint == original_candidate_fingerprint

    assert result.assertions["authoritative"] is False

    # No candidate activation occurred.
    assert workspace.active_generation_id == scenario["active_id"]
    assert scenario["candidate"].state == "candidate"


@pytest.mark.integration
def test_postgresql_rejects_replay_evidence_updates_and_deletes(db):
    """PostgreSQL must reject updates and deletes of replay evidence."""

    scenario = create_recovery_scenario(db)

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=mock_granite(),
    )

    result = executor.execute_fixture(
        scenario["ctx"],
        scenario["job"].id,
        scenario["impacted_fixture"].id,
    )

    fixture_id = scenario["impacted_fixture"].id
    result_id = result.id

    # ---------------------------------------------------------------
    # 1. Attempt forbidden UPDATE and DELETE operations.
    # ---------------------------------------------------------------

    statements = [
        (
            "UPDATE recovery_replay_fixtures SET question = question WHERE id = :id",
            fixture_id,
        ),
        (
            "DELETE FROM recovery_replay_fixtures WHERE id = :id",
            fixture_id,
        ),
        (
            "UPDATE recovery_replay_results SET outcome = outcome WHERE id = :id",
            result_id,
        ),
        (
            "DELETE FROM recovery_replay_results WHERE id = :id",
            result_id,
        ),
    ]

    for sql, row_id in statements:
        # Nested transaction allows the expected database error
        # without aborting the outer test transaction.
        with (
            pytest.raises(
                DBAPIError,
                match="immutable",
            ),
            db.begin_nested(),
        ):
            db.execute(
                text(sql),
                {"id": row_id},
            )

    # ---------------------------------------------------------------
    # 2. Both protected records must still exist.
    # ---------------------------------------------------------------

    fixture_count = db.execute(
        text("SELECT COUNT(*) FROM recovery_replay_fixtures WHERE id = :fixture_id"),
        {"fixture_id": fixture_id},
    ).scalar_one()

    result_count = db.execute(
        text("SELECT COUNT(*) FROM recovery_replay_results WHERE id = :result_id"),
        {"result_id": result_id},
    ).scalar_one()

    assert fixture_count == 1
    assert result_count == 1

    # ---------------------------------------------------------------
    # 3. Stored fingerprints must remain unchanged.
    # ---------------------------------------------------------------

    saved = db.get(
        RecoveryReplayResult,
        result_id,
    )

    assert saved is not None

    assert saved.fixture_digest == result.fixture_digest

    assert saved.candidate_fingerprint == result.candidate_fingerprint

    assert saved.assertions["authoritative"] is False

    # ---------------------------------------------------------------
    # 4. Active memory must remain untouched.
    # ---------------------------------------------------------------

    workspace = db.get(
        MemoryWorkspace,
        scenario["ctx"].workspace_id,
    )

    db.refresh(workspace)

    assert workspace.active_generation_id == scenario["active_id"]
    assert scenario["candidate"].state == "candidate"
