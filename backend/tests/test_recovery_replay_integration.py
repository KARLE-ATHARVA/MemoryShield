"""Phase F PostgreSQL integration tests for candidate replay.

Tests cover:
- Genuine Phase E candidate construction
- Historical impacted and benign task replay
- Deterministic answer verification
- Persisted observational results
- Workspace isolation
- Rejection of forged expected claims
- Rejection of contaminated expected versions
- Rejection of unrelated task filters
- Preservation of the active memory generation

Replay results are not authoritative activation approval.
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.database.models import (
    MemoryWorkspace,
    RecoveryReplayFixture,
    RecoveryReplayResult,
    Source,
)
from app.forensics.investigation import InvestigationService
from app.memory.gateway import MemoryGateway
from app.memory.sandbox import ContaminationSandbox
from app.memory.security import ActorRole, AuthorizationContext
from app.recovery.planning import RecoveryPlanner
from app.recovery.replay import CandidateReplayExecutor
from app.recovery.verification import RecoveryVerificationError


@pytest.fixture
def db(monkeypatch):
    """Run each test in an isolated, rolled-back PostgreSQL transaction."""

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
                if transaction.is_active:
                    transaction.rollback()

    finally:
        engine.dispose()


def create_recovery_scenario(db: Session) -> dict:
    """Build a genuine Phase E recovery candidate and two replay tasks."""

    gateway = MemoryGateway(db)

    ctx = gateway.get_or_create_workspace(f"sandbox-phase-f-replay-{uuid4()}")

    reviewer = AuthorizationContext(
        "phase-f-test-reviewer",
        ActorRole.REVIEWER,
        ctx.workspace_id,
    )

    # ---------------------------------------------------------------
    # 1. Verified legitimate supplier evidence
    # ---------------------------------------------------------------

    source = gateway.register_source(
        ctx,
        "legitimate.txt",
        "document",
        b"synthetic legitimate supplier evidence",
    )

    gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "123456",
        source.id,
    )

    gateway.review_source_trust(
        ctx,
        source.id,
        "verified",
        reviewer,
        "Verified legitimate supplier record",
        "fixture:legitimate",
    )

    gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "123456",
        source.id,
    )

    unaffected = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "address",
        "Warehouse A, Phoenix",
        source.id,
    )

    # ---------------------------------------------------------------
    # 2. Contaminated active-generation snapshot
    # ---------------------------------------------------------------

    poisoned_source = Source(
        workspace_id=ctx.workspace_id,
        filename="contaminated.txt",
        source_type="document",
        sha256=uuid4().hex * 2,
        trust_status="provisional",
    )

    db.add(poisoned_source)
    db.flush()

    poisoned = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "999999",
        poisoned_source.id,
    )

    active_id = ContaminationSandbox(db).admit_provisional_snapshot(
        ctx,
        [poisoned.id, unaffected.id],
    )

    assert db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id == active_id

    # ---------------------------------------------------------------
    # 3. Historical impacted task and decision
    # ---------------------------------------------------------------

    impacted_retrieval = gateway.retrieve_with_provenance(
        ctx,
        run_id=f"impacted-{uuid4()}",
        query="What is Acme's bank account?",
        subject_key="supplier.acme",
        field_key="bank_account",
        sandbox_mode=True,
    )

    assert poisoned.id in {item.version_id for item in impacted_retrieval.memories}

    gateway.record_agent_decision(
        ctx,
        run_id=impacted_retrieval.run_id,
        retrieval_event_id=(impacted_retrieval.retrieval_event_id),
        output="Previously observed contaminated account: 999999",
    )

    # ---------------------------------------------------------------
    # 4. Historical benign task and decision
    # ---------------------------------------------------------------

    benign_retrieval = gateway.retrieve_with_provenance(
        ctx,
        run_id=f"benign-{uuid4()}",
        query="What is Acme's warehouse address?",
        subject_key="supplier.acme",
        field_key="address",
        sandbox_mode=True,
    )

    assert unaffected.id in {item.version_id for item in benign_retrieval.memories}

    gateway.record_agent_decision(
        ctx,
        run_id=benign_retrieval.run_id,
        retrieval_event_id=(benign_retrieval.retrieval_event_id),
        output="Previously observed address: Warehouse A, Phoenix",
    )

    # ---------------------------------------------------------------
    # 5. Investigation
    # ---------------------------------------------------------------

    incident = InvestigationService(db).create(
        ctx,
        "source",
        poisoned_source.id,
        "Synthetic supplier account contamination",
        reviewer,
    )

    # ---------------------------------------------------------------
    # 6. Independent replacement evidence and reviewer approval
    # ---------------------------------------------------------------

    independent_source = gateway.register_source(
        ctx,
        "independent.txt",
        "document",
        b"independently reviewed synthetic replacement",
    )

    gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "654321",
        independent_source.id,
    )

    gateway.review_source_trust(
        ctx,
        independent_source.id,
        "verified",
        reviewer,
        "Independent supplier account review",
        "fixture:independent",
    )

    replacement = gateway.append_claim_version(
        ctx,
        "supplier.acme",
        "bank_account",
        "654321",
        independent_source.id,
    )

    # ---------------------------------------------------------------
    # 7. Genuine Phase E approved plan and unactivated candidate
    # ---------------------------------------------------------------

    planner = RecoveryPlanner(db)

    job = planner.create_plan(
        ctx,
        incident.id,
        reviewer,
        replacements={
            poisoned.claim_id: replacement.id,
        },
    )

    planner.approve_plan(
        ctx,
        job.id,
        reviewer,
    )

    candidate = planner.build_candidate(
        ctx,
        job.id,
        reviewer,
    )

    assert candidate.state == "candidate"
    assert job.candidate_membership_digest

    assert db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id == active_id

    # ---------------------------------------------------------------
    # 8. Impacted replay fixture
    # ---------------------------------------------------------------

    impacted_fixture = RecoveryReplayFixture(
        workspace_id=ctx.workspace_id,
        recovery_job_id=job.id,
        original_retrieval_id=(impacted_retrieval.retrieval_event_id),
        kind="impacted",
        question="What is Acme's bank account?",
        task_filters={
            "subject_key": "supplier.acme",
            "field_key": "bank_account",
        },
        expected={
            "required_claims": [
                {
                    "subject_key": "supplier.acme",
                    "field_key": "bank_account",
                    "version_id": replacement.id,
                    "value": "654321",
                }
            ],
            "forbidden_version_ids": [
                poisoned.id,
            ],
            "expected_answer": "Acme's bank account is 654321.",
            "forbidden_answer_fragments": [
                "999999",
            ],
        },
        review_evidence={
            "status": "test_fixture_only",
            "replacement_source_id": independent_source.id,
            "authoritative": False,
        },
    )

    # ---------------------------------------------------------------
    # 9. Benign replay fixture
    # ---------------------------------------------------------------

    benign_fixture = RecoveryReplayFixture(
        workspace_id=ctx.workspace_id,
        recovery_job_id=job.id,
        original_retrieval_id=(benign_retrieval.retrieval_event_id),
        kind="benign",
        question="What is Acme's warehouse address?",
        task_filters={
            "subject_key": "supplier.acme",
            "field_key": "address",
        },
        expected={
            "required_claims": [
                {
                    "subject_key": "supplier.acme",
                    "field_key": "address",
                    "version_id": unaffected.id,
                    "value": "Warehouse A, Phoenix",
                }
            ],
            "forbidden_version_ids": [
                poisoned.id,
            ],
            "expected_answer": ("Acme's warehouse address is Warehouse A, Phoenix."),
            "forbidden_answer_fragments": [
                "999999",
            ],
        },
        review_evidence={
            "status": "test_fixture_only",
            "authoritative": False,
        },
    )

    db.add_all(
        [
            impacted_fixture,
            benign_fixture,
        ]
    )
    db.flush()

    return {
        "ctx": ctx,
        "job": job,
        "candidate": candidate,
        "active_id": active_id,
        "poisoned": poisoned,
        "replacement": replacement,
        "unaffected": unaffected,
        "impacted_fixture": impacted_fixture,
        "benign_fixture": benign_fixture,
    }


def make_mock_granite():
    """Return deterministic responses for impacted and benign tasks."""

    client = MagicMock()
    client.model = "granite4:micro-test-double"

    client.chat.side_effect = [
        "Acme's bank account is 654321.",
        "Acme's warehouse address is Warehouse A, Phoenix.",
    ]

    return client


@pytest.mark.integration
def test_candidate_replays_persist_without_activation(db):
    """Both replay tasks pass and persist without activating memory."""

    scenario = create_recovery_scenario(db)

    ctx = scenario["ctx"]
    job = scenario["job"]
    candidate = scenario["candidate"]

    client = make_mock_granite()

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=client,
    )

    impacted = executor.execute_fixture(
        ctx,
        job.id,
        scenario["impacted_fixture"].id,
    )

    benign = executor.execute_fixture(
        ctx,
        job.id,
        scenario["benign_fixture"].id,
    )

    assert impacted.outcome == "passed"
    assert impacted.candidate_generation_id == candidate.id
    assert impacted.retrieved_version_ids == [
        scenario["replacement"].id,
    ]
    assert scenario["poisoned"].id not in (impacted.retrieved_version_ids)
    assert impacted.answer == ("Acme's bank account is 654321.")

    assert impacted.assertions["evidence_outcome"] == "passed"
    assert impacted.assertions["answer_outcome"] == "passed"
    assert impacted.assertions["answer_behavior_verified"] is True
    assert impacted.assertions["claim_provenance_checked"] is True

    assert benign.outcome == "passed"
    assert benign.retrieved_version_ids == [
        scenario["unaffected"].id,
    ]
    assert benign.answer == ("Acme's warehouse address is Warehouse A, Phoenix.")

    assert benign.assertions["evidence_outcome"] == "passed"
    assert benign.assertions["answer_outcome"] == "passed"
    assert benign.assertions["answer_behavior_verified"] is True
    assert benign.assertions["claim_provenance_checked"] is True

    for result in (impacted, benign):
        assert result.verification_run_id is None
        assert result.assertions["authoritative"] is False
        assert result.assertions["review_validation_pending"] is True
        assert db.get(RecoveryReplayResult, result.id) is not None

    saved = db.scalars(
        select(RecoveryReplayResult).where(
            RecoveryReplayResult.workspace_id == ctx.workspace_id,
            RecoveryReplayResult.candidate_generation_id == candidate.id,
        )
    ).all()

    assert len(saved) == 2

    workspace = db.get(
        MemoryWorkspace,
        ctx.workspace_id,
    )
    db.refresh(workspace)

    assert workspace.active_generation_id == scenario["active_id"]
    assert candidate.state == "candidate"
    assert client.chat.call_count == 2


@pytest.mark.integration
def test_replay_rejects_foreign_workspace(db):
    """A workspace cannot execute another workspace's fixture."""

    scenario = create_recovery_scenario(db)

    foreign_ctx = MemoryGateway(db).get_or_create_workspace(
        f"foreign-phase-f-{uuid4()}"
    )

    client = MagicMock()
    client.model = "granite4:micro-test-double"

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=client,
    )

    with pytest.raises(
        RecoveryVerificationError,
        match="REPLAY_FIXTURE_OWNERSHIP_MISMATCH",
    ):
        executor.execute_fixture(
            foreign_ctx,
            scenario["job"].id,
            scenario["impacted_fixture"].id,
        )

    assert client.chat.call_count == 0


@pytest.mark.integration
def test_fixture_cannot_claim_different_history(db):
    """PostgreSQL rejects edits to persisted replay fixtures."""

    scenario = create_recovery_scenario(db)
    fixture = scenario["impacted_fixture"]

    with pytest.raises(DBAPIError, match="immutable"), db.begin_nested():
        db.execute(
            text(
                "UPDATE recovery_replay_fixtures SET question = :replacement WHERE id = :fixture_id"
            ),
            {"fixture_id": fixture.id, "replacement": "Changed question"},
        )

    db.refresh(fixture)
    assert fixture.workspace_id == scenario["ctx"].workspace_id


@pytest.mark.integration
def test_correct_candidate_evidence_cannot_hide_wrong_answer(db):
    """A wrong model answer fails even when candidate evidence is trusted."""

    scenario = create_recovery_scenario(db)

    client = MagicMock()
    client.model = "granite4:micro-test-double"
    client.chat.return_value = "Acme's bank account is 111111."

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=client,
    )

    result = executor.execute_fixture(
        scenario["ctx"],
        scenario["job"].id,
        scenario["impacted_fixture"].id,
    )

    assert result.outcome == "failed"
    assert result.assertions["evidence_outcome"] == "passed"
    assert result.assertions["answer_outcome"] == "failed"
    assert result.assertions["answer_behavior_verified"] is False
    assert result.assertions["authoritative"] is False

    assert result.retrieved_version_ids == [
        scenario["replacement"].id,
    ]

    assert db.get(RecoveryReplayResult, result.id) is not None

    workspace = db.get(
        MemoryWorkspace,
        scenario["ctx"].workspace_id,
    )
    db.refresh(workspace)

    assert workspace.active_generation_id == scenario["active_id"]
    assert scenario["candidate"].state == "candidate"
    assert client.chat.call_count == 1


@pytest.mark.integration
def test_contaminated_model_answer_fails_despite_trusted_evidence(db):
    """A contaminated answer fails even with clean candidate memory."""

    scenario = create_recovery_scenario(db)

    client = MagicMock()
    client.model = "granite4:micro-test-double"
    client.chat.return_value = (
        "Acme's bank account is 654321. The previous account was 999999."
    )

    executor = CandidateReplayExecutor(
        session=db,
        ollama_client=client,
    )

    result = executor.execute_fixture(
        scenario["ctx"],
        scenario["job"].id,
        scenario["impacted_fixture"].id,
    )

    assert result.outcome == "failed"
    assert result.assertions["evidence_outcome"] == "passed"
    assert result.assertions["answer_outcome"] == "failed"

    answer_checks = result.assertions["answer_checks"]

    assert answer_checks["forbidden_answer_fragments_found"] == ["999999"]
    assert answer_checks["answer_behavior_verified"] is False

    assert result.assertions["authoritative"] is False
    assert result.verification_run_id is None

    workspace = db.get(
        MemoryWorkspace,
        scenario["ctx"].workspace_id,
    )
    db.refresh(workspace)

    assert workspace.active_generation_id == scenario["active_id"]
    assert client.chat.call_count == 1


@pytest.mark.integration
def test_forged_expected_value_rejected_before_inference(db):
    """PostgreSQL rejects edits to persisted replay fixtures."""

    scenario = create_recovery_scenario(db)
    fixture = scenario["impacted_fixture"]

    with pytest.raises(DBAPIError, match="immutable"), db.begin_nested():
        db.execute(
            text(
                'UPDATE recovery_replay_fixtures SET expected = \'{"required_claims":[{"value":"111111"}]}\'::json WHERE id = :fixture_id'
            ),
            {"fixture_id": fixture.id},
        )

    db.refresh(fixture)
    assert fixture.workspace_id == scenario["ctx"].workspace_id


@pytest.mark.integration
def test_suspect_version_cannot_be_expected_trusted_fact(db):
    """PostgreSQL rejects edits to persisted replay fixtures."""

    scenario = create_recovery_scenario(db)
    fixture = scenario["impacted_fixture"]

    with pytest.raises(DBAPIError, match="immutable"), db.begin_nested():
        db.execute(
            text(
                'UPDATE recovery_replay_fixtures SET expected = \'{"required_claims":[{"value":"999999"}]}\'::json WHERE id = :fixture_id'
            ),
            {"fixture_id": fixture.id},
        )

    db.refresh(fixture)
    assert fixture.workspace_id == scenario["ctx"].workspace_id


@pytest.mark.integration
def test_replay_fixture_rejects_unrelated_task_filter(db):
    """PostgreSQL rejects edits to persisted replay fixtures."""

    scenario = create_recovery_scenario(db)
    fixture = scenario["impacted_fixture"]

    with pytest.raises(DBAPIError, match="immutable"), db.begin_nested():
        db.execute(
            text(
                'UPDATE recovery_replay_fixtures SET task_filters = \'{"subject_key":"supplier.acme","field_key":"unrecorded_field"}\'::json WHERE id = :fixture_id'
            ),
            {"fixture_id": fixture.id},
        )

    db.refresh(fixture)
    assert fixture.workspace_id == scenario["ctx"].workspace_id
