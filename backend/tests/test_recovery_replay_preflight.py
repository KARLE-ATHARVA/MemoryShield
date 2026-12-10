"""Unit tests for the Phase F replay preflight gate."""

from __future__ import annotations

from copy import copy
from types import SimpleNamespace

from app.recovery.replay_integrity import replay_fixture_digest
from app.recovery.replay_preflight import assess_replay_preflight

WORKSPACE_ID = "workspace-test"
JOB_ID = "recovery-job-test"
CANDIDATE_ID = "candidate-test"
CANDIDATE_FINGERPRINT = "a" * 64


def make_fixture(fixture_id: str, kind: str):
    return SimpleNamespace(
        id=fixture_id,
        workspace_id=WORKSPACE_ID,
        recovery_job_id=JOB_ID,
        original_retrieval_id=f"retrieval-{fixture_id}",
        kind=kind,
        question=f"Question for {kind}",
        task_filters={"subject_key": "supplier.acme"},
        expected={"expected_answer": "Trusted answer"},
        review_evidence={
            "status": "test_fixture_only",
            "authoritative": False,
        },
    )


def make_result(fixture):
    return SimpleNamespace(
        id=f"result-{fixture.id}",
        workspace_id=WORKSPACE_ID,
        fixture_id=fixture.id,
        verification_run_id=None,
        candidate_generation_id=CANDIDATE_ID,
        outcome="passed",
        assertions={
            "authoritative": False,
            "review_validation_pending": True,
        },
        candidate_fingerprint=CANDIDATE_FINGERPRINT,
        fixture_digest=replay_fixture_digest(fixture),
    )


def assess(fixtures, results):
    return assess_replay_preflight(
        workspace_id=WORKSPACE_ID,
        recovery_job_id=JOB_ID,
        candidate_generation_id=CANDIDATE_ID,
        candidate_fingerprint=CANDIDATE_FINGERPRINT,
        fixtures=fixtures,
        results=results,
    )


def baseline():
    impacted = make_fixture("fixture-1", "impacted")
    benign = make_fixture("fixture-2", "benign")

    return (
        [impacted, benign],
        [make_result(impacted), make_result(benign)],
    )


def test_complete_replay_is_still_not_authoritative():
    fixtures, results = baseline()

    decision = assess(fixtures, results)

    assert decision.complete is True
    assert decision.authoritative is False
    assert decision.reasons == ()
    assert decision.checked_fixture_count == 2
    assert decision.checked_result_count == 2


def test_missing_benign_replay_fails_closed():
    fixtures, results = baseline()

    decision = assess(fixtures[:1], results[:1])

    assert decision.complete is False
    assert decision.authoritative is False
    assert "BENIGN_REPLAY_MISSING" in decision.reasons


def test_failed_replay_cannot_pass_preflight():
    fixtures, results = baseline()

    results[0].outcome = "failed"

    decision = assess(fixtures, results)

    assert decision.complete is False
    assert "REPLAY_RESULT_NOT_PASSED" in decision.reasons


def test_stale_candidate_fingerprint_is_rejected():
    fixtures, results = baseline()

    results[0].candidate_fingerprint = "b" * 64

    decision = assess(fixtures, results)

    assert decision.complete is False
    assert "STALE_CANDIDATE_FINGERPRINT" in decision.reasons


def test_modified_fixture_expectations_are_detected():
    fixtures, results = baseline()

    changed = copy(fixtures[0])
    changed.expected = {
        **changed.expected,
        "expected_answer": "Forged answer",
    }

    decision = assess([changed, fixtures[1]], results)

    assert decision.complete is False
    assert "STALE_REPLAY_FIXTURE_DIGEST" in decision.reasons


def test_foreign_workspace_evidence_is_rejected():
    fixtures, results = baseline()

    results[0].workspace_id = "foreign-workspace"

    decision = assess(fixtures, results)

    assert decision.complete is False
    assert "RESULT_WORKSPACE_MISMATCH" in decision.reasons


def test_duplicate_replay_result_is_rejected():
    fixtures, results = baseline()

    decision = assess(fixtures, [*results, results[0]])

    assert decision.complete is False
    assert "DUPLICATE_REPLAY_RESULT" in decision.reasons


def test_missing_result_is_rejected():
    fixtures, results = baseline()

    decision = assess(fixtures, results[:1])

    assert decision.complete is False
    assert "REPLAY_RESULTS_MISSING" in decision.reasons


def test_forged_authoritative_flag_is_rejected():
    fixtures, results = baseline()

    results[0].assertions = {
        "authoritative": True,
        "review_validation_pending": False,
    }

    decision = assess(fixtures, results)

    assert decision.complete is False
    assert "INVALID_OBSERVATIONAL_ASSERTIONS" in decision.reasons


def test_wrong_candidate_is_rejected():
    fixtures, results = baseline()

    results[0].candidate_generation_id = "other-candidate"

    decision = assess(fixtures, results)

    assert decision.complete is False
    assert "RESULT_CANDIDATE_MISMATCH" in decision.reasons
