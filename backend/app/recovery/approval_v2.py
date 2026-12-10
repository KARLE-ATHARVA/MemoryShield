"""Versioned Ed25519 approvals for a complete recovery replay snapshot.

V1 fixture signatures are never accepted here. This module contains no
private signing keys or default trusted reviewers.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.recovery.replay_integrity import replay_fixture_digest

SCHEMA = "memoryshield-recovery-approval-ed25519-v2"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def replay_result_digest(result: object) -> str:
    """Hash replay outcome and all observable fields influencing its meaning."""
    obj = {"schema": "memoryshield-replay-result-v2"}
    for name in (
        "id",
        "workspace_id",
        "fixture_id",
        "candidate_generation_id",
        "candidate_fingerprint",
        "fixture_digest",
        "outcome",
        "answer",
        "retrieved_version_ids",
        "assertions",
        "model_used",
    ):
        obj[name] = getattr(result, name)
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def evidence_manifest(fixtures: Sequence[object], results: Sequence[object]) -> dict:
    """Build a reproducible signed manifest, rejecting ambiguous duplicates."""
    fixture_ids = [str(f.id) for f in fixtures]
    result_ids = [str(r.id) for r in results]
    if (
        not fixture_ids
        or len(fixture_ids) != len(set(fixture_ids))
        or not result_ids
        or len(result_ids) != len(set(result_ids))
    ):
        raise ValueError("AMBIGUOUS_REPLAY_EVIDENCE")
    return {
        "schema": "memoryshield-replay-evidence-manifest-v2",
        "fixtures": sorted(
            ({"id": f.id, "digest": replay_fixture_digest(f)} for f in fixtures),
            key=lambda x: x["id"],
        ),
        "results": sorted(
            (
                {
                    "id": r.id,
                    "fixture_id": r.fixture_id,
                    "digest": replay_result_digest(r),
                }
                for r in results
            ),
            key=lambda x: x["id"],
        ),
    }


@dataclass(frozen=True)
class RecoveryApprovalV2:
    approval_id: str
    workspace_id: str
    recovery_job_id: str
    candidate_generation_id: str
    workspace_revision: int
    candidate_fingerprint: str
    evidence_manifest: dict
    requester_id: str
    reviewer_id: str
    key_id: str
    issued_at: str
    expires_at: str
    decision: str
    signature: str


def approval_message_v2(approval: RecoveryApprovalV2) -> bytes:
    return canonical_bytes(
        {
            "schema": SCHEMA,
            "approval_id": approval.approval_id,
            "workspace_id": approval.workspace_id,
            "recovery_job_id": approval.recovery_job_id,
            "candidate_generation_id": approval.candidate_generation_id,
            "workspace_revision": approval.workspace_revision,
            "candidate_fingerprint": approval.candidate_fingerprint,
            "evidence_manifest": approval.evidence_manifest,
            "requester_id": approval.requester_id,
            "reviewer_id": approval.reviewer_id,
            "key_id": approval.key_id,
            "issued_at": approval.issued_at,
            "expires_at": approval.expires_at,
            "decision": approval.decision,
        }
    )


def _date(value: str) -> datetime:
    d = datetime.fromisoformat(value)
    if d.utcoffset() is None:
        raise ValueError("TIMESTAMP_MUST_HAVE_TIMEZONE")
    return d.astimezone(UTC)


def validate_approval_v2(
    approval: RecoveryApprovalV2,
    *,
    workspace_id: str,
    recovery_job_id: str,
    candidate_generation_id: str,
    workspace_revision: int,
    candidate_fingerprint: str,
    manifest: dict,
    public_keys: Mapping[str, Ed25519PublicKey],
    authorized_reviewers: Collection[str],
    reviewer_key_bindings: Mapping[str, Collection[str]],
    revoked_approval_ids: Collection[str],
    now: datetime,
    revoked_key_ids: Collection[str] = (),
) -> tuple[str, ...]:
    """Return failure codes; empty means approved evidence is bound and signed.

    Callers must obtain keys/authorizations/revocations from trusted config
    and durable storage, never from the approval row itself.
    """
    reasons: set[str] = set()
    if (
        approval.workspace_id != workspace_id
        or approval.recovery_job_id != recovery_job_id
        or approval.candidate_generation_id != candidate_generation_id
        or approval.workspace_revision != workspace_revision
        or approval.candidate_fingerprint != candidate_fingerprint
        or approval.evidence_manifest != manifest
    ):
        reasons.add("SIGNED_CONTEXT_MISMATCH")
    if not isinstance(candidate_fingerprint, str) or not _SHA256.fullmatch(
        candidate_fingerprint
    ):
        reasons.add("INVALID_CANDIDATE_FINGERPRINT")
    if approval.reviewer_id == approval.requester_id:
        reasons.add("SELF_APPROVAL_FORBIDDEN")
    if (
        not approval.requester_id
        or not approval.reviewer_id
        or not approval.approval_id
    ):
        reasons.add("INVALID_APPROVAL_IDENTITIES")
    if approval.reviewer_id not in authorized_reviewers:
        reasons.add("REVIEWER_NOT_AUTHORIZED")
    if approval.key_id not in reviewer_key_bindings.get(approval.reviewer_id, ()):
        reasons.add("REVIEWER_KEY_BINDING_MISMATCH")
    if approval.approval_id in revoked_approval_ids:
        reasons.add("APPROVAL_REVOKED")
    if approval.key_id in revoked_key_ids:
        reasons.add("REVIEWER_KEY_REVOKED")
    if approval.decision != "approved":
        reasons.add("APPROVAL_NOT_GRANTED")
    try:
        if now.utcoffset() is None:
            raise ValueError("INVALID_VERIFICATION_TIME")
        start, end = _date(approval.issued_at), _date(approval.expires_at)
        if end <= start or start > now.astimezone(UTC) or now.astimezone(UTC) >= end:
            reasons.add("APPROVAL_OUTSIDE_VALIDITY_WINDOW")
    except (ValueError, TypeError, AttributeError, OverflowError):
        reasons.add("INVALID_APPROVAL_TIMESTAMPS")
    key = public_keys.get(approval.key_id)
    if not isinstance(key, Ed25519PublicKey):
        reasons.add("TRUSTED_PUBLIC_KEY_UNAVAILABLE")
    else:
        try:
            raw = base64.b64decode(approval.signature, validate=True)
            if len(raw) != 64:
                raise ValueError("INVALID_SIGNATURE_LENGTH")
            key.verify(raw, approval_message_v2(approval))
        except (InvalidSignature, ValueError, TypeError, binascii.Error):
            reasons.add("APPROVAL_SIGNATURE_INVALID")
    return tuple(sorted(reasons))
