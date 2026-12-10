"""Independent, fail-closed C8 recovery verification (no activation).

The caller MUST provide an independently authenticated verifier database session
with REPEATABLE READ or SERIALIZABLE isolation and independently trusted key
configuration. It MUST commit the resulting append-only verification run.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.database.models import (
    MemoryGeneration,
    MemoryWorkspace,
    RecoveryJob,
    RecoveryReplayFixture,
    RecoveryReplayResult,
    RecoveryVerificationRun,
    RetrievalEvent,
)
from app.database.phase_f_connections import validate_privileged_connection
from app.memory.gateway import WorkspaceContext
from app.recovery.approval_v2 import (
    RecoveryApprovalV2,
    evidence_manifest,
    validate_approval_v2,
)
from app.recovery.planning import (
    RecoveryPlanner,
    RecoveryPlanningError,
    RecoveryStaleError,
)
from app.recovery.replay_preflight import assess_replay_preflight
from app.recovery.verification import (
    RecoveryVerificationError,
    RecoveryVerificationService,
)

POLICY = "phase-f-authoritative-v2"


class AuthoritativeVerificationUnavailable(RuntimeError):
    """A verifier cannot establish authority; never interpret as PASS."""


class AuthoritativeVerificationService:
    def __init__(
        self,
        session: Session,
        *,
        public_keys: Mapping[str, Ed25519PublicKey],
        authorized_reviewers: Collection[str],
        reviewer_key_bindings: Mapping[str, Collection[str]],
        revoked_key_ids: Collection[str] = (),
    ) -> None:
        self.session = session
        self.public_keys = public_keys
        self.authorized_reviewers = authorized_reviewers
        self.reviewer_key_bindings = reviewer_key_bindings
        self.revoked_key_ids = revoked_key_ids

    def verify(
        self, ctx: WorkspaceContext, job_id: str, *, now: datetime | None = None
    ) -> RecoveryVerificationRun:
        """Persist and return an independently checked verification decision.

        This code deliberately does NOT update the recovery job, report,
        candidate state, or active workspace generation.
        """
        # Check independent login BEFORE reading recovery records.
        validate_privileged_connection(
            self.session, expected_role="memoryshield_verifier"
        )
        isolation = (
            self.session.execute(text("SHOW transaction_isolation"))
            .scalar_one()
            .lower()
        )
        if isolation not in {"repeatable read", "serializable"}:
            raise AuthoritativeVerificationUnavailable(
                "VERIFIER_SNAPSHOT_ISOLATION_REQUIRED"
            )
        if (
            not self.public_keys
            or not self.authorized_reviewers
            or not self.reviewer_key_bindings
        ):
            raise AuthoritativeVerificationUnavailable(
                "TRUSTED_REVIEWER_REGISTRY_MISSING"
            )
        now = now or datetime.now(UTC)
        if now.utcoffset() is None:
            raise AuthoritativeVerificationUnavailable("VERIFICATION_CLOCK_INVALID")

        ws = self.session.get(MemoryWorkspace, ctx.workspace_id)
        job = self.session.get(RecoveryJob, job_id)
        if (
            ws is None
            or ws.workspace_key != ctx.workspace_key
            or job is None
            or not isinstance(job.plan, dict)
            or job.plan.get("workspace_id") != ws.id
            or not job.candidate_generation_id
        ):
            raise AuthoritativeVerificationUnavailable("RECOVERY_CONTEXT_UNAVAILABLE")
        candidate = self.session.get(MemoryGeneration, job.candidate_generation_id)
        if candidate is None or candidate.workspace_id != ws.id:
            raise AuthoritativeVerificationUnavailable("CANDIDATE_CONTEXT_INVALID")

        basic = RecoveryVerificationService(self.session)
        reasons: set[str] = set()
        checks: dict = {}
        if candidate.state != "candidate" or candidate.base_revision != ws.revision:
            reasons.add("CANDIDATE_STALE_OR_INELIGIBLE")
        try:
            RecoveryPlanner(self.session)._validate_candidate(job, ws)
            memories = basic.retrieve_candidate(ctx, job_id)
            if (
                basic.planner._candidate_digest(candidate)
                != job.candidate_membership_digest
            ):
                reasons.add("MEMBERSHIP_DIGEST_MISMATCH")
            present = {item.version_id for item in memories}
            suspect = set(job.plan.get("suspect_version_ids", []))
            if present & suspect:
                reasons.add("POISONED_CLAIM_PRESENT")
            required = {
                action["version_id"]
                for action in job.plan.get("actions", [])
                if isinstance(action, dict)
                and action.get("action") == "PRESERVE_UNAFFECTED"
            }
            if not required <= present:
                reasons.add("PRESERVED_CLAIMS_MISSING")
        except (
            RecoveryPlanningError,
            RecoveryStaleError,
            RecoveryVerificationError,
            ValueError,
            KeyError,
        ):
            reasons.add("CANDIDATE_VALIDATION_FAILED")

        fingerprint = basic.fingerprint(ctx, job, candidate, ws)
        fixtures = list(
            self.session.scalars(
                select(RecoveryReplayFixture).where(
                    RecoveryReplayFixture.workspace_id == ws.id,
                    RecoveryReplayFixture.recovery_job_id == job.id,
                )
            ).all()
        )
        fixture_ids = [f.id for f in fixtures]
        results = list(
            self.session.scalars(
                select(RecoveryReplayResult).where(
                    RecoveryReplayResult.workspace_id == ws.id,
                    RecoveryReplayResult.candidate_generation_id == candidate.id,
                )
            ).all()
        )
        # Reject replay rows for other jobs' fixtures rather than silently
        # filtering them to produce a false complete evidence picture.
        if any(r.fixture_id not in fixture_ids for r in results):
            reasons.add("UNEXPECTED_REPLAY_RESULT")

        preflight = assess_replay_preflight(
            workspace_id=ws.id,
            recovery_job_id=job.id,
            candidate_generation_id=candidate.id,
            candidate_fingerprint=fingerprint,
            fixtures=fixtures,
            results=results,
        )
        reasons.update(preflight.reasons)
        checks["preflight"] = {
            "complete": preflight.complete,
            "reasons": list(preflight.reasons),
        }
        if not preflight.complete:
            reasons.add("REPLAY_PREFLIGHT_FAILED")

        for result in results:
            assertions = result.assertions or {}
            if (
                result.outcome != "passed"
                or assertions.get("answer_behavior_verified") is not True
                or assertions.get("evidence_outcome") != "passed"
                or assertions.get("answer_outcome") != "passed"
                or assertions.get("claim_provenance_checked") is not True
            ):
                reasons.add("REPLAY_BEHAVIOR_NOT_VERIFIED")

        # Every historically impacted retrieval must be represented by an
        # impacted replay fixture; benign control coverage remains mandatory.
        suspect = set(job.plan.get("suspect_version_ids", []))
        events = self.session.scalars(
            select(RetrievalEvent).where(RetrievalEvent.workspace_id == ws.id)
        ).all()
        impacted_ids = {
            event.id
            for event in events
            if suspect.intersection(event.retrieved_version_ids or [])
        }
        replayed_impacted_ids = {
            f.original_retrieval_id for f in fixtures if f.kind == "impacted"
        }
        if not impacted_ids or not impacted_ids <= replayed_impacted_ids:
            reasons.add("INCOMPLETE_IMPACTED_REPLAY_COVERAGE")

        try:
            manifest = evidence_manifest(fixtures, results)
        except (TypeError, ValueError, AttributeError):
            manifest = {"invalid": True}
            reasons.add("EVIDENCE_MANIFEST_INVALID")

        rows = (
            self.session.execute(
                text("""
            SELECT id, workspace_id, recovery_job_id, candidate_generation_id,
                workspace_revision, candidate_fingerprint, evidence_manifest,
                requester_id, reviewer_id, key_id, issued_at, expires_at,
                decision, signature
            FROM public.recovery_approvals_v2
            WHERE workspace_id = :ws AND recovery_job_id = :job
            ORDER BY id
        """),
                {"ws": ws.id, "job": job.id},
            )
            .mappings()
            .all()
        )
        if len(rows) != 1:
            reasons.add("EXACTLY_ONE_V2_APPROVAL_REQUIRED")
        else:
            record = rows[0]
            approval = RecoveryApprovalV2(
                approval_id=record["id"],
                workspace_id=record["workspace_id"],
                recovery_job_id=record["recovery_job_id"],
                candidate_generation_id=record["candidate_generation_id"],
                workspace_revision=record["workspace_revision"],
                candidate_fingerprint=record["candidate_fingerprint"],
                evidence_manifest=record["evidence_manifest"],
                requester_id=record["requester_id"],
                reviewer_id=record["reviewer_id"],
                key_id=record["key_id"],
                issued_at=record["issued_at"],
                expires_at=record["expires_at"],
                decision=record["decision"],
                signature=record["signature"],
            )
            revocations = set(
                self.session.execute(
                    text("""
                SELECT approval_id FROM public.recovery_approval_v2_revocations
                WHERE approval_id = :id
            """),
                    {"id": approval.approval_id},
                ).scalars()
            )
            if approval.requester_id != job.plan.get("created_by"):
                reasons.add("REQUESTER_MISMATCH")
            reasons.update(
                validate_approval_v2(
                    approval,
                    workspace_id=ws.id,
                    recovery_job_id=job.id,
                    candidate_generation_id=candidate.id,
                    workspace_revision=ws.revision,
                    candidate_fingerprint=fingerprint,
                    manifest=manifest,
                    public_keys=self.public_keys,
                    authorized_reviewers=self.authorized_reviewers,
                    reviewer_key_bindings=self.reviewer_key_bindings,
                    revoked_approval_ids=revocations,
                    revoked_key_ids=self.revoked_key_ids,
                    now=now,
                )
            )
        decision = "passed" if not reasons else "failed"
        run = RecoveryVerificationRun(
            workspace_id=ws.id,
            recovery_job_id=job.id,
            candidate_generation_id=candidate.id,
            baseline_generation_id=ws.active_generation_id,
            workspace_revision=ws.revision,
            input_fingerprint=fingerprint,
            policy_version=POLICY,
            decision=decision,
            results={
                "checks": checks,
                "failure_codes": sorted(reasons),
                "approval_ids": [r["id"] for r in rows],
                "manifest": manifest,
                "candidate_membership_digest": job.candidate_membership_digest,
                "verifier_role": "memoryshield_verifier",
            },
            completed_at=now,
        )
        self.session.add(run)
        self.session.flush()
        return run
