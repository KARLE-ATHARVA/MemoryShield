"""V2 cryptographic binding tests; uses ephemeral in-memory test keys only."""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.recovery.approval_v2 import (
    RecoveryApprovalV2,
    approval_message_v2,
    validate_approval_v2,
)

NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)


def case():
    private = Ed25519PrivateKey.generate()
    manifest = {
        "schema": "memoryshield-replay-evidence-manifest-v2",
        "fixtures": [{"id": "f1", "digest": "a" * 64}],
        "results": [{"id": "r1", "fixture_id": "f1", "digest": "b" * 64}],
    }
    unsigned = RecoveryApprovalV2(
        approval_id="a1",
        workspace_id="w1",
        recovery_job_id="j1",
        candidate_generation_id="c1",
        workspace_revision=5,
        candidate_fingerprint="c" * 64,
        evidence_manifest=manifest,
        requester_id="operator",
        reviewer_id="reviewer",
        key_id="key1",
        issued_at=(NOW - timedelta(minutes=1)).isoformat(),
        expires_at=(NOW + timedelta(hours=1)).isoformat(),
        decision="approved",
        signature="",
    )

    def sign(v):
        return replace(
            v, signature=base64.b64encode(private.sign(approval_message_v2(v))).decode()
        )

    args = {
        "workspace_id": "w1",
        "recovery_job_id": "j1",
        "candidate_generation_id": "c1",
        "workspace_revision": 5,
        "candidate_fingerprint": "c" * 64,
        "manifest": manifest,
        "public_keys": {"key1": private.public_key()},
        "authorized_reviewers": {"reviewer"},
        "reviewer_key_bindings": {"reviewer": {"key1"}},
        "revoked_approval_ids": set(),
        "now": NOW,
    }
    return sign(unsigned), sign, args


def test_valid_v2_signature():
    approval, _, args = case()
    assert validate_approval_v2(approval, **args) == ()


def test_signed_evidence_and_revision_replay_rejected():
    approval, _, args = case()
    for name, value in (
        ("workspace_id", "w2"),
        ("candidate_generation_id", "c2"),
        ("workspace_revision", 6),
        ("candidate_fingerprint", "d" * 64),
        ("manifest", {"fixtures": [], "results": []}),
    ):
        assert "SIGNED_CONTEXT_MISMATCH" in validate_approval_v2(
            approval, **(args | {name: value})
        )


def test_tampered_signature_rejected():
    approval, _, args = case()
    assert "APPROVAL_SIGNATURE_INVALID" in validate_approval_v2(
        replace(approval, signature=base64.b64encode(bytes(64)).decode()), **args
    )


def test_revocation_and_unknown_reviewer_rejected():
    approval, _, args = case()
    assert "APPROVAL_REVOKED" in validate_approval_v2(
        approval, **(args | {"revoked_approval_ids": {"a1"}})
    )
    assert "REVIEWER_NOT_AUTHORIZED" in validate_approval_v2(
        approval, **(args | {"authorized_reviewers": set()})
    )
    assert "REVIEWER_KEY_REVOKED" in validate_approval_v2(
        approval, **(args | {"revoked_key_ids": {"key1"}})
    )


def test_approval_not_reusable_after_resigning_v1_like_fields():
    approval, sign, args = case()
    changed = sign(replace(approval, candidate_generation_id="different", signature=""))
    assert "SIGNED_CONTEXT_MISMATCH" in validate_approval_v2(changed, **args)


def test_expired_rejected():
    approval, _, args = case()
    assert "APPROVAL_OUTSIDE_VALIDITY_WINDOW" in validate_approval_v2(
        approval, **(args | {"now": NOW + timedelta(hours=2)})
    )
