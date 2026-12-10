"""Phase F deterministic verification and narrowly-scoped recovery activation.

No LLM output is an authorization input. The fingerprint is SHA-256 of
canonical JSON containing the immutable plan, candidate membership,
source/version state, and workspace baseline.

Recovery activation remains explicitly disabled until authoritative
behavioral replay evidence and the privileged database boundary are complete.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    Claim,
    ClaimVersion,
    GenerationClaimVersion,
    MemoryGeneration,
    MemoryWorkspace,
    RecoveryJob,
    RecoveryReport,
    RecoveryVerificationRun,
    RetrievalEvent,
    Source,
)
from app.memory.gateway import (
    CrossWorkspaceError,
    RetrievedMemory,
    WorkspaceContext,
)
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    require_authorization,
)
from app.recovery.planning import (
    RecoveryPlanner,
    RecoveryPlanningError,
    RecoveryStaleError,
)

VERIFICATION_POLICY_VERSION = "phase-f-v1"


class RecoveryVerificationError(ValueError):
    pass


class RecoveryActivationError(RecoveryVerificationError):
    pass


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


class RecoveryVerificationService:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.planner = RecoveryPlanner(session)

    def _job(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        lock: bool = False,
    ) -> RecoveryJob:
        stmt = select(RecoveryJob).where(RecoveryJob.id == job_id)

        if lock:
            stmt = stmt.with_for_update()

        job = self.session.scalar(stmt)

        if job is None or job.plan.get("workspace_id") != ctx.workspace_id:
            raise RecoveryVerificationError("RECOVERY_JOB_NOT_FOUND")

        return job

    def _membership(
        self,
        candidate: MemoryGeneration,
    ) -> list[
        tuple[
            GenerationClaimVersion,
            ClaimVersion,
            Claim,
            Source,
        ]
    ]:
        rows = self.session.execute(
            select(
                GenerationClaimVersion,
                ClaimVersion,
                Claim,
                Source,
            )
            .join(
                ClaimVersion,
                ClaimVersion.id == GenerationClaimVersion.version_id,
            )
            .join(
                Claim,
                Claim.id == GenerationClaimVersion.claim_id,
            )
            .join(
                Source,
                Source.id == ClaimVersion.source_id,
            )
            .where(GenerationClaimVersion.generation_id == candidate.id)
            .order_by(
                GenerationClaimVersion.claim_id,
                GenerationClaimVersion.version_id,
            )
        ).all()

        return list(rows)

    def fingerprint(
        self,
        ctx: WorkspaceContext,
        job: RecoveryJob,
        candidate: MemoryGeneration,
        ws: MemoryWorkspace,
    ) -> str:
        members = self._membership(candidate)

        payload = {
            "algorithm": "sha256-canonical-json-v1",
            "policy_version": VERIFICATION_POLICY_VERSION,
            "workspace_id": ctx.workspace_id,
            "workspace_revision": ws.revision,
            "active_generation_id": ws.active_generation_id,
            "job_id": job.id,
            "plan": job.plan,
            "candidate_id": candidate.id,
            "candidate_digest": (job.candidate_membership_digest),
            "members": [
                {
                    "claim": membership.claim_id,
                    "version": membership.version_id,
                    "version_trust": version.trust_status,
                    "visibility": version.visibility_status,
                    "source": source.id,
                    "source_trust": source.trust_status,
                }
                for membership, version, _claim, source in members
            ],
        }

        return hashlib.sha256(_canonical(payload).encode()).hexdigest()

    def retrieve_candidate(
        self,
        ctx: WorkspaceContext,
        job_id: str,
    ) -> tuple[RetrievedMemory, ...]:
        """Retrieve explicit recovery candidate without active fallback."""

        job = self._job(ctx, job_id)

        candidate = self.session.get(
            MemoryGeneration,
            job.candidate_generation_id,
        )

        if (
            candidate is None
            or candidate.workspace_id != ctx.workspace_id
            or candidate.state != "candidate"
        ):
            raise RecoveryVerificationError("CANDIDATE_INELIGIBLE")

        rows = self._membership(candidate)

        memories: list[RetrievedMemory] = []

        for membership, version, claim, source in rows:
            if (
                membership.workspace_id != ctx.workspace_id
                or claim.workspace_id != ctx.workspace_id
            ):
                raise CrossWorkspaceError("Candidate membership is cross-workspace.")

            if (
                version.visibility_status != "eligible"
                or version.trust_status != "verified"
                or source.trust_status != "verified"
            ):
                raise RecoveryVerificationError("CANDIDATE_EVIDENCE_INELIGIBLE")

            memories.append(
                RetrievedMemory(
                    version.id,
                    claim.id,
                    source.id,
                    claim.subject_key,
                    claim.field_key,
                    version.value,
                    version.version_number,
                )
            )

        return tuple(memories)

    def verify(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        actor: AuthorizationContext,
    ) -> RecoveryVerificationRun:
        """Record fail-closed verification pending authoritative replay."""

        require_authorization(
            actor,
            ctx.workspace_id,
            frozenset({ActorRole.REVIEWER}),
        )

        ws = self.session.get(
            MemoryWorkspace,
            ctx.workspace_id,
        )

        job = self._job(ctx, job_id)

        checks: list[dict] = []
        failure_codes: list[str] = []

        candidate = self.session.get(
            MemoryGeneration,
            job.candidate_generation_id,
        )

        if ws is None or candidate is None:
            raise RecoveryVerificationError("CANDIDATE_OR_WORKSPACE_MISSING")

        try:
            self.planner._validate_candidate(job, ws)

            checks.append(
                {
                    "id": "identity_and_plan",
                    "outcome": "pass",
                }
            )

        except (
            RecoveryPlanningError,
            RecoveryStaleError,
        ) as exc:
            failure_codes.append("PLAN_OR_CANDIDATE_INVALID")

            checks.append(
                {
                    "id": "identity_and_plan",
                    "outcome": "fail",
                    "reason": str(exc),
                }
            )

        try:
            memories = self.retrieve_candidate(
                ctx,
                job_id,
            )

            actual = self.planner._candidate_digest(candidate)

            if actual != job.candidate_membership_digest:
                raise RecoveryVerificationError("MEMBERSHIP_DIGEST_MISMATCH")

            excluded = set(job.plan.get("suspect_version_ids", []))

            if any(item.version_id in excluded for item in memories):
                raise RecoveryVerificationError("POISONED_VERSION_PRESENT")

            required = {
                action["version_id"]
                for action in job.plan.get("actions", [])
                if action["action"] == "PRESERVE_UNAFFECTED"
            }

            present = {item.version_id for item in memories}

            if not required.issubset(present):
                raise RecoveryVerificationError("UNAFFECTED_KNOWLEDGE_MISSING")

            checks.append(
                {
                    "id": "candidate_retrieval_and_membership",
                    "outcome": "pass",
                    "version_ids": sorted(present),
                }
            )

        except (
            CrossWorkspaceError,
            RecoveryVerificationError,
        ) as exc:
            failure_codes.append(str(exc))

            checks.append(
                {
                    "id": "candidate_retrieval_and_membership",
                    "outcome": "fail",
                    "reason": str(exc),
                }
            )

        # Historical exposure alone does not prove that a
        # behavioral replay has passed.
        suspects = set(job.plan.get("suspect_version_ids", []))

        historical_events = self.session.scalars(
            select(RetrievalEvent).where(
                RetrievalEvent.workspace_id == ctx.workspace_id
            )
        ).all()

        impacted = [
            event
            for event in historical_events
            if suspects.intersection(event.retrieved_version_ids or [])
        ]

        if not impacted:
            failure_codes.append("INSUFFICIENT_AFFECTED_REPLAY_HISTORY")

            checks.append(
                {
                    "id": "impacted_replay",
                    "outcome": "insufficient_evidence",
                }
            )

        else:
            failure_codes.append("BEHAVIORAL_REPLAY_NOT_YET_VERIFIED")

            checks.append(
                {
                    "id": "impacted_replay",
                    "outcome": "insufficient_evidence",
                    "retrieval_event_ids": [event.id for event in impacted],
                    "reason": (
                        "Historical retrieval exposure is not proof "
                        "of successful behavioral replay."
                    ),
                }
            )

        decision = (
            "passed"
            if not failure_codes
            else (
                "insufficient_evidence"
                if any(code.startswith("INSUFFICIENT") for code in failure_codes)
                else "failed"
            )
        )

        fingerprint = self.fingerprint(
            ctx,
            job,
            candidate,
            ws,
        )

        run = RecoveryVerificationRun(
            workspace_id=ctx.workspace_id,
            recovery_job_id=job.id,
            candidate_generation_id=candidate.id,
            baseline_generation_id=(ws.active_generation_id),
            workspace_revision=ws.revision,
            input_fingerprint=fingerprint,
            policy_version=VERIFICATION_POLICY_VERSION,
            decision=decision,
            results={
                "checks": checks,
                "failure_codes": failure_codes,
                "membership_digest": (job.candidate_membership_digest),
            },
            completed_at=datetime.now(UTC),
        )

        self.session.add(run)
        self.session.flush()

        self._upsert_report(
            job,
            run,
            ("verified" if decision == "passed" else "verification_failed"),
        )

        return run

    def _upsert_report(
        self,
        job: RecoveryJob,
        run: RecoveryVerificationRun,
        disposition: str,
    ) -> RecoveryReport:
        report = self.session.scalar(
            select(RecoveryReport).where(RecoveryReport.recovery_job_id == job.id)
        )

        payload = {
            "incident_id": job.incident_id,
            "recovery_job_id": job.id,
            "workspace_id": run.workspace_id,
            "candidate_generation_id": (run.candidate_generation_id),
            "verification_fingerprint": (run.input_fingerprint),
            "policy_version": run.policy_version,
            "disposition": disposition,
            "verification": run.results,
            "unsupported_capabilities": [
                "derived-artifact regeneration",
                "outage audit persistence",
            ],
        }

        if report is None:
            report = RecoveryReport(
                workspace_id=run.workspace_id,
                recovery_job_id=job.id,
                verification_id=run.id,
                disposition=disposition,
                report=payload,
            )

            self.session.add(report)

        else:
            (
                report.verification_id,
                report.disposition,
                report.report,
            ) = (
                run.id,
                disposition,
                payload,
            )

        self.session.flush()
        return report

    def activate(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        verification_id: str,
        actor: AuthorizationContext,
    ) -> MemoryWorkspace:
        """Recovery activation is disabled pending Phase F security work."""

        require_authorization(
            actor,
            ctx.workspace_id,
            frozenset({ActorRole.REVIEWER}),
        )

        # Fail closed BEFORE any database state transitions.
        #
        # Existing passed verification rows cannot establish:
        # - authenticated replay fixture approval
        # - immutable replay result provenance
        # - complete impacted and benign behavioral coverage
        # - privileged PostgreSQL separation
        #
        # This guard must remain until those controls are implemented
        # and tested. Ordinary database superusers can still bypass
        # application checks, so it is not a database security boundary.
        raise RecoveryActivationError("ACTIVATION_DISABLED_PENDING_REPLAY_AUTHORITY")
