"""Unit tests for database-backed replay approval verification.

Database rows are simulated here. PostgreSQL constraints and triggers
are tested separately in test_recovery_replay_approval_storage.py.
"""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.recovery.replay_approval import (
    ReplayFixtureApproval,
    approval_message,
)
from app.recovery.replay_approval_store import assess_stored_fixture_approvals
from app.recovery.replay_integrity import replay_fixture_digest

WORKSPACE = "workspace-test"
JOB = "recovery-job-test"
REQUESTER = "requester-test"
REVIEWER = "reviewer-test"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


class FakeMappingResult:
    def __init__(self, rows):
        self.rows = rows

    def mappings(self):
        return self

    def all(self):
        return self.rows

    def __iter__(self):
        return iter(self.rows)


class FakeSession:
    def __init__(self, approval_rows, revocation_rows=()):
        self.approval_rows = list(approval_rows)
        self.revocation_rows = list(revocation_rows)

    def execute(self, statement, params):
        assert params == {
            "workspace_id": WORKSPACE,
            "recovery_job_id": JOB,
        }

        sql = str(statement)

        if "FROM recovery_replay_approval_revocations" in sql:
            return FakeMappingResult(self.revocation_rows)

        assert "FROM recovery_replay_approvals" in sql

        return FakeMappingResult(self.approval_rows)


def make_fixture(fixture_id):
    return SimpleNamespace(
        id=fixture_id,
        workspace_id=WORKSPACE,
        recovery_job_id=JOB,
        original_retrieval_id=f"retrieval-{fixture_id}",
        kind="impacted",
        question="What is Acme's bank account?",
        task_filters={
            "subject_key": "supplier.acme",
            "field_key": "bank_account",
        },
        expected={
            "expected_answer": "Acme's bank account is 654321.",
        },
        review_evidence={
            "status": "test_fixture_only",
            "authoritative": False,
        },
    )


def make_case():
    private_key = Ed25519PrivateKey.generate()
    fixture = make_fixture("fixture-one")

    unsigned = ReplayFixtureApproval(
        approval_id="approval-one",
        fixture_id=fixture.id,
        workspace_id=WORKSPACE,
        recovery_job_id=JOB,
        fixture_digest=replay_fixture_digest(fixture),
        requester_id=REQUESTER,
        reviewer_id=REVIEWER,
        evidence_reference="independent-test-review",
        key_id="test-reviewer-key",
        issued_at=(NOW - timedelta(minutes=10)).isoformat(),
        expires_at=(NOW + timedelta(days=1)).isoformat(),
        decision="approved",
        signature="",
    )

    def sign(approval):
        signature = private_key.sign(approval_message(approval))
        return replace(
            approval,
            signature=base64.b64encode(signature).decode("ascii"),
        )

    approval = sign(unsigned)

    row = {
        "id": approval.approval_id,
        "fixture_id": approval.fixture_id,
        "workspace_id": approval.workspace_id,
        "recovery_job_id": approval.recovery_job_id,
        "fixture_digest": approval.fixture_digest,
        "requester_id": approval.requester_id,
        "reviewer_id": approval.reviewer_id,
        "evidence_reference": approval.evidence_reference,
        "key_id": approval.key_id,
        "issued_at": approval.issued_at,
        "expires_at": approval.expires_at,
        "decision": approval.decision,
        "signature": approval.signature,
    }

    return {
        "fixture": fixture,
        "row": row,
        "sign": sign,
        "public_keys": {
            "test-reviewer-key": private_key.public_key(),
        },
    }


def assess(case, rows=None, revocations=(), **overrides):
    if rows is None:
        rows = [case["row"]]

    kwargs = {
        "session": FakeSession(rows, revocations),
        "workspace_id": WORKSPACE,
        "recovery_job_id": JOB,
        "requester_id": REQUESTER,
        "fixtures": [case["fixture"]],
        "public_keys": case["public_keys"],
        "authorized_reviewers": {REVIEWER},
        "reviewer_key_bindings": {
            REVIEWER: {"test-reviewer-key"},
        },
        "now": NOW,
    }

    kwargs.update(overrides)

    return assess_stored_fixture_approvals(**kwargs)


def test_stored_valid_approval_remains_non_authoritative():
    case = make_case()

    decision = assess(case)

    assert decision.complete is True
    assert decision.authoritative is False
    assert decision.reasons == ()
    assert decision.checked_fixture_count == 1
    assert decision.checked_approval_count == 1


def test_missing_stored_approval_is_rejected():
    case = make_case()

    decision = assess(case, rows=[])

    assert decision.complete is False
    assert "STORED_APPROVALS_MISSING" in decision.reasons


def test_duplicate_stored_approval_is_rejected():
    case = make_case()

    extra_row = {
        **case["row"],
        "id": "approval-two",
    }

    decision = assess(
        case,
        rows=[case["row"], extra_row],
    )

    assert decision.complete is False
    assert "DUPLICATE_STORED_APPROVAL" in decision.reasons


def test_revoked_stored_approval_is_rejected():
    case = make_case()

    decision = assess(
        case,
        revocations=[{"approval_id": "approval-one"}],
    )

    assert decision.complete is False
    assert "APPROVAL_REVOKED" in decision.reasons


def test_forged_stored_signature_is_rejected():
    case = make_case()

    forged = {
        **case["row"],
        "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
    }

    decision = assess(case, rows=[forged])

    assert decision.complete is False
    assert "APPROVAL_SIGNATURE_INVALID" in decision.reasons


def test_reviewer_cannot_use_another_reviewers_key():
    case = make_case()

    decision = assess(
        case,
        reviewer_key_bindings={
            REVIEWER: {"some-other-key"},
        },
    )

    assert decision.complete is False
    assert "REVIEWER_KEY_BINDING_MISMATCH" in decision.reasons


def test_modified_fixture_invalidates_stored_approval():
    case = make_case()

    case["fixture"].expected = {
        "expected_answer": "Forged bank account",
    }

    decision = assess(case)

    assert decision.complete is False
    assert "FIXTURE_DIGEST_MISMATCH" in decision.reasons


def test_wrong_requester_cannot_reuse_approval():
    case = make_case()

    decision = assess(
        case,
        requester_id="different-requester",
    )

    assert decision.complete is False
    assert "APPROVAL_CONTEXT_MISMATCH" in decision.reasons


def test_unexpected_stored_approval_is_rejected():
    case = make_case()

    other = {
        **case["row"],
        "id": "approval-unexpected",
        "fixture_id": "unrecognized-fixture",
    }

    decision = assess(
        case,
        rows=[case["row"], other],
    )

    assert decision.complete is False
    assert "UNEXPECTED_STORED_APPROVAL" in decision.reasons
