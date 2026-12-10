"""Evidence-binding tests for C8 signatures."""

from types import SimpleNamespace

import pytest

from app.recovery.approval_v2 import evidence_manifest, replay_result_digest


def fixture(id):
    return SimpleNamespace(
        id=id,
        workspace_id="w",
        recovery_job_id="j",
        original_retrieval_id="r",
        kind="impacted",
        question="What?",
        task_filters={"subject_key": "s"},
        expected={"required_claims": []},
        review_evidence={"authoritative": False},
    )


def result(id):
    return SimpleNamespace(
        id=id,
        workspace_id="w",
        fixture_id="f1",
        candidate_generation_id="c",
        candidate_fingerprint="a" * 64,
        fixture_digest="b" * 64,
        outcome="passed",
        answer="safe",
        retrieved_version_ids=["v1"],
        assertions={"answer_behavior_verified": True},
        model_used="local",
    )


def test_manifest_is_deterministic():
    a = evidence_manifest([fixture("f1"), fixture("f2")], [result("r1"), result("r2")])
    b = evidence_manifest([fixture("f2"), fixture("f1")], [result("r2"), result("r1")])
    assert a == b


def test_result_tampering_changes_digest():
    r = result("r1")
    original = replay_result_digest(r)
    r.answer = "poisoned"
    assert replay_result_digest(r) != original


def test_duplicate_evidence_fails_closed():
    with pytest.raises(ValueError, match="AMBIGUOUS_REPLAY_EVIDENCE"):
        evidence_manifest([fixture("f1"), fixture("f1")], [result("r1")])
