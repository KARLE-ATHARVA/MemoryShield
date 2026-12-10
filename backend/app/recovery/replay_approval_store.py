"""Read and validate durable Phase F replay fixture approvals.

This module treats PostgreSQL approval rows as untrusted evidence.
It checks signatures against independently supplied public keys and
reviewer-to-key bindings.

A complete approval check is non-authoritative. It does not authorize
recovery verification or activation.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.recovery.replay_approval import (
    ReplayFixtureApproval,
    verify_fixture_approval,
)


@dataclass(frozen=True)
class StoredApprovalDecision:
    complete: bool
    authoritative: bool
    reasons: tuple[str, ...]
    checked_fixture_count: int
    checked_approval_count: int


_APPROVAL_SQL = text(
    """
    SELECT
        id, fixture_id, workspace_id, recovery_job_id,
        fixture_digest, requester_id, reviewer_id,
        evidence_reference, key_id, issued_at, expires_at,
        decision, signature
    FROM recovery_replay_approvals
    WHERE workspace_id = :workspace_id
      AND recovery_job_id = :recovery_job_id
    ORDER BY fixture_id, id
    """
)


_REVOCATION_SQL = text(
    """
    SELECT r.approval_id
    FROM recovery_replay_approval_revocations AS r
    JOIN recovery_replay_approvals AS a
      ON a.id = r.approval_id
    WHERE a.workspace_id = :workspace_id
      AND a.recovery_job_id = :recovery_job_id
    """
)


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def assess_stored_fixture_approvals(
    *,
    session: Session,
    workspace_id: str,
    recovery_job_id: str,
    requester_id: str,
    fixtures: Iterable[Any],
    public_keys: Mapping[str, Ed25519PublicKey],
    authorized_reviewers: Collection[str],
    reviewer_key_bindings: Mapping[str, Collection[str]],
    now: datetime,
) -> StoredApprovalDecision:
    """Require exactly one cryptographically valid approval per fixture.

    The public keys, reviewer authorization, reviewer-to-key bindings,
    requester identity and verification clock must be trusted inputs.

    The supplied fixture set must come from an independently validated
    and complete historical replay coverage query.

    This function never grants authoritative verification.
    """

    fixture_list = list(fixtures)
    reasons: set[str] = set()

    if not all(
        _nonempty(value) for value in (workspace_id, recovery_job_id, requester_id)
    ):
        return StoredApprovalDecision(
            complete=False,
            authoritative=False,
            reasons=("INVALID_APPROVAL_CONTEXT",),
            checked_fixture_count=len(fixture_list),
            checked_approval_count=0,
        )

    fixtures_by_id: dict[str, Any] = {}

    for fixture in fixture_list:
        fixture_id = getattr(fixture, "id", None)

        if not _nonempty(fixture_id):
            reasons.add("INVALID_APPROVAL_FIXTURE_ID")
            continue

        if fixture_id in fixtures_by_id:
            reasons.add("DUPLICATE_APPROVAL_FIXTURE")
            continue

        fixtures_by_id[fixture_id] = fixture

        if getattr(fixture, "workspace_id", None) != workspace_id:
            reasons.add("APPROVAL_FIXTURE_WORKSPACE_MISMATCH")

        if getattr(fixture, "recovery_job_id", None) != recovery_job_id:
            reasons.add("APPROVAL_FIXTURE_JOB_MISMATCH")

    if not fixtures_by_id:
        reasons.add("APPROVAL_FIXTURES_MISSING")

    params = {
        "workspace_id": workspace_id,
        "recovery_job_id": recovery_job_id,
    }

    approval_rows = (
        session.execute(
            _APPROVAL_SQL,
            params,
        )
        .mappings()
        .all()
    )

    revoked_ids = {
        row["approval_id"]
        for row in session.execute(
            _REVOCATION_SQL,
            params,
        ).mappings()
    }

    seen_fixture_ids: set[str] = set()

    for row in approval_rows:
        fixture_id = row["fixture_id"]

        if fixture_id not in fixtures_by_id:
            reasons.add("UNEXPECTED_STORED_APPROVAL")
            continue

        if fixture_id in seen_fixture_ids:
            reasons.add("DUPLICATE_STORED_APPROVAL")
            continue

        seen_fixture_ids.add(fixture_id)

        approval = ReplayFixtureApproval(
            approval_id=row["id"],
            fixture_id=fixture_id,
            workspace_id=row["workspace_id"],
            recovery_job_id=row["recovery_job_id"],
            fixture_digest=row["fixture_digest"],
            requester_id=row["requester_id"],
            reviewer_id=row["reviewer_id"],
            evidence_reference=row["evidence_reference"],
            key_id=row["key_id"],
            issued_at=row["issued_at"],
            expires_at=row["expires_at"],
            decision=row["decision"],
            signature=row["signature"],
        )

        # Bind signer identity to the trusted key registry.
        # A valid signature from somebody else's key is insufficient.
        reviewer_keys = reviewer_key_bindings.get(
            approval.reviewer_id,
            (),
        )

        if approval.key_id not in reviewer_keys:
            reasons.add("REVIEWER_KEY_BINDING_MISMATCH")

        check = verify_fixture_approval(
            fixture=fixtures_by_id[fixture_id],
            approval=approval,
            workspace_id=workspace_id,
            recovery_job_id=recovery_job_id,
            requester_id=requester_id,
            public_keys=public_keys,
            authorized_reviewers=authorized_reviewers,
            revoked_approval_ids=revoked_ids,
            now=now,
        )

        if not check.valid:
            reasons.update(check.reasons)

    if set(fixtures_by_id) - seen_fixture_ids:
        reasons.add("STORED_APPROVALS_MISSING")

    return StoredApprovalDecision(
        complete=not reasons,
        authoritative=False,
        reasons=tuple(sorted(reasons)),
        checked_fixture_count=len(fixture_list),
        checked_approval_count=len(approval_rows),
    )
