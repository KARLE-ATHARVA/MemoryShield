"""Ed25519 verification for independently approved recovery replay fixtures.

This module verifies signatures only. It never creates production
signatures, issues reviewer authority, or activates memory.

Public keys and authorized reviewer identities must come from an
independently trusted source, not from the approval record itself.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.recovery.replay_integrity import replay_fixture_digest

APPROVAL_SCHEMA = "memoryshield-replay-approval-ed25519-v1"


@dataclass(frozen=True)
class ReplayFixtureApproval:
    approval_id: str
    fixture_id: str
    workspace_id: str
    recovery_job_id: str
    fixture_digest: str
    requester_id: str
    reviewer_id: str
    evidence_reference: str
    key_id: str
    issued_at: str
    expires_at: str
    decision: str
    signature: str


@dataclass(frozen=True)
class ApprovalCheck:
    valid: bool
    authoritative: bool
    reasons: tuple[str, ...]


def approval_message(approval: ReplayFixtureApproval) -> bytes:
    """Return the canonical, versioned payload signed by the reviewer."""

    payload = {
        "schema": APPROVAL_SCHEMA,
        "approval_id": approval.approval_id,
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
    }

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _parse_timestamp(value: str) -> datetime:
    """Parse a timezone-aware ISO 8601 timestamp."""

    if not isinstance(value, str):
        raise TypeError("Timestamp must be a string")

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timezone-aware timestamp required")

    return parsed.astimezone(UTC)


def verify_fixture_approval(
    *,
    fixture: object,
    approval: ReplayFixtureApproval,
    workspace_id: str,
    recovery_job_id: str,
    requester_id: str,
    public_keys: Mapping[str, Ed25519PublicKey],
    authorized_reviewers: Collection[str],
    revoked_approval_ids: Collection[str],
    now: datetime,
) -> ApprovalCheck:
    """Validate an externally issued approval without granting authority.

    Inputs describing identities, revocations, and public keys must
    originate from trusted infrastructure.

    `valid=True` means the supplied signature and context checks passed.
    It does not imply authenticated issuance, complete historical replay
    coverage, authoritative recovery verification, or activation rights.
    """

    reasons: set[str] = set()

    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        reasons.add("INVALID_VERIFICATION_TIME")
    else:
        now = now.astimezone(UTC)

    if not all(
        isinstance(value, str) and value.strip()
        for value in (
            workspace_id,
            recovery_job_id,
            requester_id,
            approval.approval_id,
            approval.fixture_id,
            approval.reviewer_id,
            approval.evidence_reference,
            approval.key_id,
        )
    ):
        reasons.add("INVALID_APPROVAL_CONTEXT")

    if (
        getattr(fixture, "id", None) != approval.fixture_id
        or getattr(fixture, "workspace_id", None) != workspace_id
        or getattr(fixture, "recovery_job_id", None) != recovery_job_id
    ):
        reasons.add("FIXTURE_CONTEXT_MISMATCH")

    if (
        approval.workspace_id != workspace_id
        or approval.recovery_job_id != recovery_job_id
        or approval.requester_id != requester_id
    ):
        reasons.add("APPROVAL_CONTEXT_MISMATCH")

    if (
        approval.reviewer_id == requester_id
        or approval.reviewer_id == approval.requester_id
    ):
        reasons.add("SELF_APPROVAL_FORBIDDEN")

    if approval.reviewer_id not in authorized_reviewers:
        reasons.add("REVIEWER_NOT_AUTHORIZED")

    if approval.approval_id in revoked_approval_ids:
        reasons.add("APPROVAL_REVOKED")

    if approval.decision != "approved":
        reasons.add("APPROVAL_NOT_GRANTED")

    try:
        current_digest = replay_fixture_digest(fixture)
    except (TypeError, ValueError, AttributeError, OverflowError):
        reasons.add("INVALID_FIXTURE_CONTENT")
    else:
        if approval.fixture_digest != current_digest:
            reasons.add("FIXTURE_DIGEST_MISMATCH")

    try:
        issued = _parse_timestamp(approval.issued_at)
        expires = _parse_timestamp(approval.expires_at)
    except (TypeError, ValueError, AttributeError, OverflowError):
        reasons.add("INVALID_APPROVAL_TIMESTAMPS")
    else:
        if expires <= issued:
            reasons.add("INVALID_APPROVAL_LIFETIME")

        if isinstance(now, datetime) and now.tzinfo is not None:
            if issued > now:
                reasons.add("APPROVAL_NOT_YET_VALID")

            if expires <= now:
                reasons.add("APPROVAL_EXPIRED")

    public_key = public_keys.get(approval.key_id)

    if not isinstance(public_key, Ed25519PublicKey):
        reasons.add("TRUSTED_PUBLIC_KEY_UNAVAILABLE")
    else:
        try:
            signature = base64.b64decode(
                approval.signature,
                validate=True,
            )

            if len(signature) != 64:
                raise ValueError("Invalid Ed25519 signature length")

            public_key.verify(
                signature,
                approval_message(approval),
            )
        except (
            InvalidSignature,
            ValueError,
            TypeError,
            AttributeError,
            binascii.Error,
        ):
            reasons.add("APPROVAL_SIGNATURE_INVALID")

    return ApprovalCheck(
        valid=not reasons,
        authoritative=False,
        reasons=tuple(sorted(reasons)),
    )
