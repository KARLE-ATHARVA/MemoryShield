"""Deterministic, read-only recovery preview based on persisted evidence."""

from __future__ import annotations

import hashlib
import json

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database.models import (
    Claim,
    ClaimVersion,
    DependencyEdge,
    GenerationClaimVersion,
    MemoryArtifact,
    MemoryGeneration,
    MemorySecurityAudit,
    MemoryWorkspace,
    RecoveryJob,
    Source,
)
from app.forensics.investigation import InvestigationService
from app.memory.gateway import MemoryGateway, WorkspaceContext, WorkspaceNotFoundError
from app.memory.policy import POLICY_VERSION
from app.memory.security import ActorRole, AuthorizationContext, require_authorization


class RecoveryPlanningError(ValueError):
    """The requested evidence cannot produce a safe recovery preview."""


class RecoveryPlanner:
    """Preview candidate membership without changing active memory or trust."""

    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def _plan_digest(plan: dict) -> str:
        return hashlib.sha256(
            json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def create_plan(
        self,
        ctx: WorkspaceContext,
        incident_id: str,
        actor: AuthorizationContext,
        replacements: dict[str, str] | None = None,
    ) -> RecoveryJob:
        """Append a proposed plan and audit entry; the caller owns the transaction."""
        plan = self.preview(ctx, incident_id, actor, replacements=replacements)
        plan["created_by"] = actor.actor_id
        plan["plan_version"] = 1
        job = RecoveryJob(incident_id=incident_id, status="planned", plan=plan)
        self.session.add(job)
        self.session.flush()
        self.session.add(
            MemorySecurityAudit(
                workspace_id=ctx.workspace_id,
                actor_id=actor.actor_id,
                actor_role=actor.role.value,
                operation="recovery_plan_created",
                target_id=job.id,
                old_status="none",
                new_status="planned",
                reason="Recovery preview persisted for review; no candidate was created.",
                policy_version=POLICY_VERSION,
            )
        )
        self.session.flush()
        return job

    def get_plan(
        self, ctx: WorkspaceContext, job_id: str, actor: AuthorizationContext
    ) -> RecoveryJob:
        require_authorization(
            actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER, ActorRole.SYSTEM})
        )
        job = self.session.get(RecoveryJob, job_id)
        if job is None or job.plan.get("workspace_id") != ctx.workspace_id:
            raise RecoveryPlanningError("Recovery plan unavailable in this workspace.")
        InvestigationService(self.session).get(ctx, job.incident_id)
        return job

    def record_failure(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        actor: AuthorizationContext,
        operation: str,
    ) -> None:
        """Record an unsuccessful attempt after its operation was rolled back."""
        if operation not in {"approve", "candidate"}:
            raise RecoveryPlanningError("Unsupported failure operation.")
        job = self.get_plan(ctx, job_id, actor)
        require_authorization(actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER}))
        self.session.add(
            MemorySecurityAudit(
                workspace_id=ctx.workspace_id,
                actor_id=actor.actor_id,
                actor_role=actor.role.value,
                operation=f"recovery_{operation}_failed",
                target_id=job.id,
                old_status=job.status,
                new_status=job.status,
                reason="Attempt rejected; transaction rolled back; no completion asserted.",
                policy_version=POLICY_VERSION,
            )
        )
        self.session.flush()

    def approve_plan(
        self, ctx: WorkspaceContext, job_id: str, actor: AuthorizationContext
    ) -> RecoveryJob:
        """Approve an unchanged proposal; this never alters memory state."""
        require_authorization(actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER}))
        ws = self.session.scalar(
            select(MemoryWorkspace)
            .where(
                MemoryWorkspace.id == ctx.workspace_id,
                MemoryWorkspace.workspace_key == ctx.workspace_key,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if ws is None:
            raise WorkspaceNotFoundError("Invalid workspace context.")
        job = self.session.scalar(
            select(RecoveryJob)
            .where(RecoveryJob.id == job_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if job is None or job.plan.get("workspace_id") != ws.id:
            raise RecoveryPlanningError("Recovery plan unavailable in this workspace.")
        InvestigationService(self.session).get(ctx, job.incident_id)
        if job.status != "planned":
            raise RecoveryPlanningError("Only an unapproved plan can be approved.")
        current = self.preview(
            ctx,
            job.incident_id,
            actor,
            replacements=job.plan.get("selected_replacements"),
        )
        stored = {
            key: value
            for key, value in job.plan.items()
            if key not in {"created_by", "plan_version"}
        }
        if current != stored:
            raise RecoveryPlanningError(
                "Plan is stale or evidence has changed; create a new plan."
            )
        job.status = "approved"
        self.session.add(
            MemorySecurityAudit(
                workspace_id=ws.id,
                actor_id=actor.actor_id,
                actor_role=actor.role.value,
                operation="recovery_plan_approved",
                target_id=job.id,
                old_status="planned",
                new_status="approved",
                reason=f"plan_sha256={self._plan_digest(job.plan)}; plan={json.dumps(job.plan, sort_keys=True, separators=(',', ':'))}",
                policy_version=POLICY_VERSION,
            )
        )
        self.session.flush()
        return job

    def build_candidate(
        self, ctx: WorkspaceContext, job_id: str, actor: AuthorizationContext
    ):
        """Build a reviewed candidate; never mutate or activate live memory."""
        require_authorization(actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER}))
        ws = self.session.scalar(
            select(MemoryWorkspace)
            .where(
                MemoryWorkspace.id == ctx.workspace_id,
                MemoryWorkspace.workspace_key == ctx.workspace_key,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if ws is None:
            raise WorkspaceNotFoundError("Invalid workspace context.")
        job = self.session.scalar(
            select(RecoveryJob)
            .where(RecoveryJob.id == job_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if job is None or job.plan.get("workspace_id") != ws.id:
            raise RecoveryPlanningError("Recovery plan unavailable in this workspace.")
        InvestigationService(self.session).get(ctx, job.incident_id)
        approval = self.session.scalar(
            select(MemorySecurityAudit)
            .where(
                MemorySecurityAudit.workspace_id == ws.id,
                MemorySecurityAudit.target_id == job.id,
                MemorySecurityAudit.operation == "recovery_plan_approved",
                MemorySecurityAudit.actor_role == ActorRole.REVIEWER.value,
            )
            .order_by(
                MemorySecurityAudit.created_at.desc(), MemorySecurityAudit.id.desc()
            )
            .limit(1)
        )
        if (
            approval is None
            or f"plan_sha256={self._plan_digest(job.plan)};" not in approval.reason
        ):
            raise RecoveryPlanningError(
                "Plan approval is missing or does not match the proposal."
            )
        if job.candidate_generation_id is not None:
            generation = self.session.get(MemoryGeneration, job.candidate_generation_id)
            if (
                generation is None
                or generation.workspace_id != ws.id
                or generation.state != "candidate"
                or job.status != "verifying"
            ):
                raise RecoveryPlanningError("Recorded candidate is no longer pending.")
            return generation
        if job.status != "approved":
            raise RecoveryPlanningError("A reviewer-approved plan is required.")
        current = self.preview(
            ctx,
            job.incident_id,
            actor,
            replacements=job.plan.get("selected_replacements"),
        )
        stored = {
            key: value
            for key, value in job.plan.items()
            if key not in {"created_by", "plan_version"}
        }
        if current != stored:
            raise RecoveryPlanningError(
                "Plan is stale or evidence has changed; create a new plan."
            )
        if any(
            action["action"] == "REQUIRE_MANUAL_REVIEW" for action in current["actions"]
        ):
            raise RecoveryPlanningError("Unresolved evidence requires manual review.")
        # Legacy artifacts have no workspace ownership or supported rebuild
        # path, so their absence of recorded edges cannot prove non-impact.
        if (
            self.session.scalar(
                select(MemoryArtifact.id)
                .where(
                    or_(
                        MemoryArtifact.workspace_id.is_(None),
                        MemoryArtifact.workspace_id == ws.id,
                    )
                )
                .limit(1)
            )
            is not None
        ):
            raise RecoveryPlanningError(
                "Unscoped or workspace-owned artifacts require manual review before candidate construction."
            )
        # Artifact ownership and regeneration are not implemented. Refuse a
        # build if any recorded artifact directly depends on suspect evidence.
        incident = InvestigationService(self.session).get(ctx, job.incident_id)
        suspect_types = [
            ("claim_version", vid) for vid in current["suspect_version_ids"]
        ]
        suspect_types.append((incident.suspect_node_type, incident.suspect_node_id))
        for kind, identifier in suspect_types:
            if (
                self.session.scalar(
                    select(DependencyEdge.id)
                    .where(
                        DependencyEdge.parent_type == kind,
                        DependencyEdge.parent_id == identifier,
                        DependencyEdge.child_type == "artifact",
                    )
                    .limit(1)
                )
                is not None
            ):
                raise RecoveryPlanningError("Affected artifact requires manual repair.")
        ids = []
        for action in current["actions"]:
            vid = action.get("version_id") or action.get("replacement_version_id")
            version = self.session.get(ClaimVersion, vid)
            source = self.session.get(Source, version.source_id) if version else None
            if (
                version is None
                or source is None
                or source.workspace_id != ws.id
                or version.claim_id != action["claim_id"]
                or version.trust_status != "verified"
                or version.visibility_status != "eligible"
                or source.trust_status != "verified"
            ):
                raise RecoveryPlanningError(
                    "Candidate contains unverified or unavailable evidence."
                )
            if action["action"] in {
                "RESTORE_TRUSTED_HISTORICAL_VERSION",
                "REPLACE_WITH_VERIFIED_VERSION",
            }:
                review = self.session.scalar(
                    select(MemorySecurityAudit.id)
                    .where(
                        MemorySecurityAudit.workspace_id == ws.id,
                        MemorySecurityAudit.target_id == source.id,
                        MemorySecurityAudit.operation == "review_source_trust",
                        MemorySecurityAudit.actor_role == ActorRole.REVIEWER.value,
                        MemorySecurityAudit.new_status == "verified",
                        MemorySecurityAudit.created_at <= version.created_at,
                    )
                    .limit(1)
                )
                if review is None:
                    raise RecoveryPlanningError(
                        "Replacement lacks prior authorized source review."
                    )
            ids.append(vid)
        with self.session.begin_nested():
            candidate = MemoryGateway(self.session).create_candidate_generation(
                ctx, ids
            )
            persisted = list(
                self.session.scalars(
                    select(GenerationClaimVersion.version_id).where(
                        GenerationClaimVersion.workspace_id == ws.id,
                        GenerationClaimVersion.generation_id == candidate.id,
                    )
                ).all()
            )
            if (
                len(persisted) != len(ids)
                or set(persisted) != set(ids)
                or set(persisted).intersection(current["suspect_version_ids"])
            ):
                raise RecoveryPlanningError(
                    "Candidate relational retrieval membership failed verification."
                )
            job.candidate_generation_id = candidate.id
            job.status = "verifying"
            self.session.add(
                MemorySecurityAudit(
                    workspace_id=ws.id,
                    actor_id=actor.actor_id,
                    actor_role=actor.role.value,
                    operation="recovery_candidate_created",
                    target_id=job.id,
                    old_status="approved",
                    new_status="verifying",
                    reason=f"candidate={candidate.id}; pending Phase F verification",
                    policy_version=POLICY_VERSION,
                )
            )
            self.session.add(
                MemorySecurityAudit(
                    workspace_id=ws.id,
                    actor_id=actor.actor_id,
                    actor_role=actor.role.value,
                    operation="recovery_retrieval_membership_verified",
                    target_id=job.id,
                    old_status="candidate",
                    new_status="verified",
                    reason=f"candidate={candidate.id}; relational generation membership verified; no embeddings exist",
                    policy_version=POLICY_VERSION,
                )
            )
            self.session.flush()
        return candidate

    def preview(
        self,
        ctx: WorkspaceContext,
        incident_id: str,
        actor: AuthorizationContext,
        replacements: dict[str, str] | None = None,
    ) -> dict:
        require_authorization(
            actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER, ActorRole.SYSTEM})
        )
        ws = self.session.scalar(
            select(MemoryWorkspace).where(
                MemoryWorkspace.id == ctx.workspace_id,
                MemoryWorkspace.workspace_key == ctx.workspace_key,
            )
        )
        if ws is None:
            raise WorkspaceNotFoundError("Invalid workspace context.")
        service = InvestigationService(self.session)
        incident = service.get(ctx, incident_id)
        if incident.suspect_node_type not in {"source", "claim_version"}:
            raise RecoveryPlanningError(
                "Recovery requires a source or claim version investigation."
            )
        if ws.active_generation_id is None:
            raise RecoveryPlanningError("No active generation exists to preview.")
        trace = service.investigate(
            ctx, incident_id, "downstream", max_depth=32, max_results=1000
        )
        if trace.truncated or trace.evidence_issues:
            raise RecoveryPlanningError(
                "Forensic evidence is incomplete; manual review is required."
            )
        # Source linkage is an immutable foreign key. Do not infer that a
        # graph with missing legacy edges contains all dependent versions.
        versions = (
            select(ClaimVersion.id)
            .join(Claim, Claim.id == ClaimVersion.claim_id)
            .where(Claim.workspace_id == ctx.workspace_id)
        )
        if incident.suspect_node_type == "source":
            versions = versions.where(
                ClaimVersion.source_id == incident.suspect_node_id
            )
        else:
            versions = versions.where(ClaimVersion.id == incident.suspect_node_id)
        suspect_ids = set(self.session.scalars(versions).all())
        if not suspect_ids:
            raise RecoveryPlanningError(
                "No workspace-owned suspicious claim evidence exists."
            )
        membership = self.session.scalars(
            select(GenerationClaimVersion)
            .where(
                GenerationClaimVersion.workspace_id == ctx.workspace_id,
                GenerationClaimVersion.generation_id == ws.active_generation_id,
            )
            .order_by(GenerationClaimVersion.claim_id)
        ).all()
        if not any(member.version_id in suspect_ids for member in membership):
            raise RecoveryPlanningError(
                "No suspicious claim version is present in the active generation."
            )
        actions = []
        replacements = dict(replacements or {})
        affected_claims = {
            member.claim_id for member in membership if member.version_id in suspect_ids
        }
        if set(replacements) - affected_claims:
            raise RecoveryPlanningError(
                "Replacement selection does not match an affected claim."
            )
        downstream_ids = {
            node.node_id for node in trace.nodes if node.node_type == "claim_version"
        }
        for member in membership:
            if member.version_id not in suspect_ids:
                actions.append(
                    {
                        "action": "PRESERVE_UNAFFECTED",
                        "claim_id": member.claim_id,
                        "version_id": member.version_id,
                    }
                )
                continue
            compromised = self.session.get(ClaimVersion, member.version_id)
            if compromised is None:
                raise RecoveryPlanningError(
                    "Active generation references missing evidence."
                )
            candidates = self.session.scalars(
                select(ClaimVersion)
                .join(Source, Source.id == ClaimVersion.source_id)
                .where(
                    ClaimVersion.claim_id == member.claim_id,
                    ClaimVersion.source_id != compromised.source_id,
                    ClaimVersion.id.not_in(suspect_ids),
                    ClaimVersion.trust_status == "verified",
                    ClaimVersion.visibility_status == "eligible",
                    Source.workspace_id == ctx.workspace_id,
                    Source.trust_status == "verified",
                    select(MemorySecurityAudit.id)
                    .where(
                        MemorySecurityAudit.workspace_id == ctx.workspace_id,
                        MemorySecurityAudit.target_id == Source.id,
                        MemorySecurityAudit.operation == "review_source_trust",
                        MemorySecurityAudit.actor_role == ActorRole.REVIEWER.value,
                        MemorySecurityAudit.new_status == "verified",
                        MemorySecurityAudit.created_at <= ClaimVersion.created_at,
                    )
                    .exists(),
                    select(DependencyEdge.id)
                    .where(
                        DependencyEdge.workspace_id == ctx.workspace_id,
                        DependencyEdge.parent_type == "source",
                        DependencyEdge.parent_id == Source.id,
                        DependencyEdge.child_type == "claim_version",
                        DependencyEdge.child_id == ClaimVersion.id,
                        DependencyEdge.relationship_type == "extracted_from",
                    )
                    .exists(),
                )
                .order_by(ClaimVersion.version_number.desc(), ClaimVersion.id)
            ).all()
            candidates = [
                candidate
                for candidate in candidates
                if candidate.id not in downstream_ids
            ]
            selected_id = replacements.get(member.claim_id)
            if selected_id is not None:
                replacement = next(
                    (
                        candidate
                        for candidate in candidates
                        if candidate.id == selected_id
                    ),
                    None,
                )
                if replacement is None:
                    raise RecoveryPlanningError(
                        "Selected replacement is unavailable, unverified, or dependent on suspicious evidence."
                    )
            else:
                replacement = next(
                    (
                        candidate
                        for candidate in candidates
                        if candidate.version_number < compromised.version_number
                    ),
                    None,
                )
            actions.append(
                {
                    "action": (
                        "REPLACE_WITH_VERIFIED_VERSION"
                        if selected_id
                        else "RESTORE_TRUSTED_HISTORICAL_VERSION"
                    )
                    if replacement
                    else "REQUIRE_MANUAL_REVIEW",
                    "claim_id": member.claim_id,
                    "excluded_version_id": member.version_id,
                    "replacement_version_id": replacement.id if replacement else None,
                }
            )
        return {
            "investigation_id": incident.id,
            "workspace_id": ws.id,
            "base_generation_id": ws.active_generation_id,
            "base_revision": ws.revision,
            "suspect_version_ids": sorted(suspect_ids),
            "actions": actions,
            "selected_replacements": dict(sorted(replacements.items())),
            "ready": False,
            "limitations": [
                "Preview only; source verification history and artifact dependencies require review.",
                "No candidate has been created or activated.",
            ],
        }
