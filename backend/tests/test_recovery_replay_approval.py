"""Ed25519 replay approval verification security tests."""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.recovery.replay_approval import (
    ReplayFixtureApproval,
    approval_message,
    verify_fixture_approval,
)
from app.recovery.replay_integrity import replay_fixture_digest

WORKSPACE = "test-workspace"
JOB = "test-recovery-job"
REQUESTER = "recovery-operator"
REVIEWER = "independent-reviewer"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


@pytest.fixture
def approval_case():
    """Build an approval signed by an ephemeral test-only private key."""

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    fixture = SimpleNamespace(
        id="fixture-impacted",
        workspace_id=WORKSPACE,
        recovery_job_id=JOB,
        original_retrieval_id="historical-retrieval",
        kind="impacted",
        question="What is Acme's bank account?",
        task_filters={
            "subject_key": "supplier.acme",
            "field_key": "bank_account",
        },
        expected={
            "expected_answer": "Acme's bank account is 654321.",
            "forbidden_fragments": ["999999"],
        },
        review_evidence={
            "status": "test_fixture_only",
            "authoritative": False,
        },
    )

    def sign(approval):
        signature = private_key.sign(approval_message(approval))
        return replace(
            approval,
            signature=base64.b64encode(signature).decode("ascii"),
        )

    unsigned = ReplayFixtureApproval(
        approval_id="approval-001",
        fixture_id=fixture.id,
        workspace_id=WORKSPACE,
        recovery_job_id=JOB,
        fixture_digest=replay_fixture_digest(fixture),
        requester_id=REQUESTER,
        reviewer_id=REVIEWER,
        evidence_reference="review-record-001",
        key_id="independent-test-key",
        issued_at=(NOW - timedelta(minutes=5)).isoformat(),
        expires_at=(NOW + timedelta(days=1)).isoformat(),
        decision="approved",
        signature="",
    )

    return {
        "fixture": fixture,
        "approval": sign(unsigned),
        "sign": sign,
        "public_keys": {"independent-test-key": public_key},
    }


def check(case, **overrides):
    arguments = {
        "fixture": case["fixture"],
        "approval": case["approval"],
        "workspace_id": WORKSPACE,
        "recovery_job_id": JOB,
        "requester_id": REQUESTER,
        "public_keys": case["public_keys"],
        "authorized_reviewers": {REVIEWER},
        "revoked_approval_ids": set(),
        "now": NOW,
    }
    arguments.update(overrides)
    return verify_fixture_approval(**arguments)


def test_valid_signature_is_still_non_authoritative(approval_case):
    result = check(approval_case)

    assert result.valid is True
    assert result.authoritative is False
    assert result.reasons == ()


def test_modified_answer_is_rejected(approval_case):
    fixture = approval_case["fixture"]

    fixture.expected = {
        **fixture.expected,
        "expected_answer": "Attacker-controlled account",
    }

    result = check(approval_case)

    assert result.valid is False
    assert "FIXTURE_DIGEST_MISMATCH" in result.reasons


def test_modified_historical_question_is_rejected(approval_case):
    approval_case["fixture"].question = "Forged replay question"

    result = check(approval_case)

    assert "FIXTURE_DIGEST_MISMATCH" in result.reasons


def test_modified_filters_are_rejected(approval_case):
    approval_case["fixture"].task_filters = {"subject_key": "supplier.attacker"}

    result = check(approval_case)

    assert "FIXTURE_DIGEST_MISMATCH" in result.reasons


def test_self_approval_is_forbidden_even_if_signed(approval_case):
    approval = approval_case["sign"](
        replace(
            approval_case["approval"],
            reviewer_id=REQUESTER,
            signature="",
        )
    )

    result = check(
        approval_case,
        approval=approval,
        authorized_reviewers={REQUESTER},
    )

    assert "SELF_APPROVAL_FORBIDDEN" in result.reasons


def test_signature_tampering_is_rejected(approval_case):
    approval = replace(
        approval_case["approval"],
        signature=base64.b64encode(b"\x00" * 64).decode("ascii"),
    )

    result = check(approval_case, approval=approval)

    assert "APPROVAL_SIGNATURE_INVALID" in result.reasons


def test_foreign_workspace_is_rejected(approval_case):
    approval = replace(
        approval_case["approval"],
        workspace_id="foreign-workspace",
    )

    result = check(approval_case, approval=approval)

    assert "APPROVAL_CONTEXT_MISMATCH" in result.reasons
    assert "APPROVAL_SIGNATURE_INVALID" in result.reasons


def test_revoked_approval_is_rejected(approval_case):
    result = check(
        approval_case,
        revoked_approval_ids={"approval-001"},
    )

    assert "APPROVAL_REVOKED" in result.reasons


def test_expired_approval_is_rejected(approval_case):
    result = check(
        approval_case,
        now=NOW + timedelta(days=2),
    )

    assert "APPROVAL_EXPIRED" in result.reasons


def test_missing_public_key_is_rejected(approval_case):
    result = check(
        approval_case,
        public_keys={},
    )

    assert "TRUSTED_PUBLIC_KEY_UNAVAILABLE" in result.reasons


def test_wrong_public_key_is_rejected(approval_case):
    wrong_key = Ed25519PrivateKey.generate().public_key()

    result = check(
        approval_case,
        public_keys={"independent-test-key": wrong_key},
    )

    assert "APPROVAL_SIGNATURE_INVALID" in result.reasons


def test_unapproved_reviewer_is_rejected(approval_case):
    result = check(
        approval_case,
        authorized_reviewers=set(),
    )

    assert "REVIEWER_NOT_AUTHORIZED" in result.reasons


def test_rejected_decision_is_not_accepted(approval_case):
    approval = approval_case["sign"](
        replace(
            approval_case["approval"],
            decision="rejected",
            signature="",
        )
    )

    result = check(approval_case, approval=approval)

    assert "APPROVAL_NOT_GRANTED" in result.reasons
