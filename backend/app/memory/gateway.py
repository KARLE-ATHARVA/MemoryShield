"""Memory Gateway — workspace-scoped claim and generation operations.

This is the single controlled entry point for all persistent-memory writes
and reads.  Every operation is scoped to an explicitly resolved workspace;
callers never supply raw workspace database IDs directly.

Responsibilities
----------------
- Resolve a workspace by its application-level ``workspace_key``.
- Create claims bound to that workspace.
- Retrieve claims within that workspace only.
- Create memory generations bound to that workspace.
- Build a candidate generation from existing eligible claim versions.
- Activate a candidate generation (workspace-scoped, with optimistic lock).
- Reject any attempt to reference a generation or claim from a different
  workspace.

Trust and policy
----------------
The gateway calls ``MemoryTrustPolicy.evaluate`` before activating a
generation.  It does **not** call the policy for ingestion — ingestion is
always permitted (the policy returns ``allowed=True`` for INGEST), but the
gateway still records source provenance so forensics can trace the write.

Quarantine filter
-----------------
Normal retrieval excludes claim versions with ``visibility_status``
of ``'quarantined'`` or ``'superseded'``.  The gateway enforces this on
every read path that returns claim versions to the agent.

Concurrency
-----------
Workspace activation uses an optimistic lock on ``MemoryWorkspace.revision``.
If the revision has changed between read and write the activation raises
``StaleWorkspaceError`` and the caller must retry.

Domain independence
-------------------
No supplier names, field keys, or domain-specific constants appear here.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import (
    AgentDecision,
    Claim,
    ClaimVersion,
    GenerationClaimVersion,
    MemoryGeneration,
    MemorySecurityAudit,
    MemoryWorkspace,
    RecoveryJob,
    RetrievalEvent,
    Source,
)
from app.memory.policy import (
    POLICY_VERSION,
    MemoryPolicyContext,
    MemoryTrustPolicy,
    Operation,
    TrustLevel,
)
from app.memory.provenance import ProvenanceService
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    AuthorizationDeniedError,
    require_authorization,
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class WorkspaceNotFoundError(Exception):
    """Raised when a workspace_key does not match any known workspace."""


class CrossWorkspaceError(Exception):
    """Raised when an operation attempts to mix records from different workspaces."""


class StaleWorkspaceError(Exception):
    """Raised when an optimistic-lock mismatch is detected during activation."""


class PolicyDeniedError(Exception):
    """Raised when ``MemoryTrustPolicy`` rejects the requested operation."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Context object
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WorkspaceContext:
    """Resolved workspace identity passed to every gateway operation.

    Instances are created by ``MemoryGateway.resolve_workspace`` and must
    not be constructed by untrusted callers with an arbitrary ``workspace_id``.
    """

    workspace_key: str
    workspace_id: str


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RetrievedMemory:
    """Immutable snapshot of an agent-visible memory value."""

    version_id: str
    claim_id: str
    source_id: str
    subject_key: str
    field_key: str
    value: str
    version_number: int


@dataclass(frozen=True)
class MemoryRetrievalResult:
    """Memory snapshot and its committed-intent retrieval reference."""

    retrieval_event_id: str
    workspace_id: str
    generation_id: str | None
    run_id: str
    memories: tuple[RetrievedMemory, ...]


class MemoryGateway:
    """Workspace-scoped memory gateway.

    Parameters
    ----------
    session:
        An active SQLAlchemy ``Session``.  The gateway does not manage
        transaction boundaries; callers are responsible for commit/rollback.
    policy:
        Optional policy evaluator.  Defaults to ``MemoryTrustPolicy()``.
    """

    def __init__(
        self,
        session: Session,
        policy: MemoryTrustPolicy | None = None,
    ) -> None:
        self._session = session
        self._policy = policy or MemoryTrustPolicy()
        self._provenance = ProvenanceService(session)

    # ------------------------------------------------------------------
    # Workspace resolution
    # ------------------------------------------------------------------

    def resolve_workspace(self, workspace_key: str) -> WorkspaceContext:
        """Return a ``WorkspaceContext`` for the given key.

        Raises ``WorkspaceNotFoundError`` if no matching workspace exists.
        The returned context is the only safe way to obtain a ``workspace_id``
        for subsequent gateway operations.
        """
        ws = self._session.scalar(
            select(MemoryWorkspace).where(
                MemoryWorkspace.workspace_key == workspace_key
            )
        )
        if ws is None:
            raise WorkspaceNotFoundError(
                f"No workspace found for key '{workspace_key}'."
            )
        return WorkspaceContext(
            workspace_key=ws.workspace_key,
            workspace_id=ws.id,
        )

    def get_or_create_workspace(self, workspace_key: str) -> WorkspaceContext:
        """Return a ``WorkspaceContext``, creating the workspace if absent.

        This is a convenience helper for test setup and first-run
        initialisation.  Production callers should prefer
        ``resolve_workspace`` after explicit workspace provisioning.
        """
        ws = self._session.scalar(
            select(MemoryWorkspace).where(
                MemoryWorkspace.workspace_key == workspace_key
            )
        )
        if ws is None:
            ws = MemoryWorkspace(workspace_key=workspace_key)
            self._session.add(ws)
            self._session.flush()

        return WorkspaceContext(
            workspace_key=ws.workspace_key,
            workspace_id=ws.id,
        )

    # ------------------------------------------------------------------
    # Claim operations
    # ------------------------------------------------------------------

    def get_or_create_claim(
        self,
        ctx: WorkspaceContext,
        subject_key: str,
        field_key: str,
    ) -> Claim:
        """Return the existing claim or create a new one for this workspace.

        The claim is scoped to ``ctx.workspace_id``; the same
        ``(subject_key, field_key)`` pair in a different workspace is an
        independent claim.
        """
        claim = self._session.scalar(
            select(Claim).where(
                Claim.workspace_id == ctx.workspace_id,
                Claim.subject_key == subject_key,
                Claim.field_key == field_key,
            )
        )
        if claim is None:
            claim = Claim(
                workspace_id=ctx.workspace_id,
                subject_key=subject_key,
                field_key=field_key,
            )
            self._session.add(claim)
            self._session.flush()

        return claim

    def get_eligible_versions(
        self,
        ctx: WorkspaceContext,
        subject_key: str | None = None,
        field_key: str | None = None,
    ) -> list[ClaimVersion]:
        """Return eligible (non-quarantined, non-superseded) claim versions.

        Results are scoped to ``ctx.workspace_id``.  Optionally filtered
        by ``subject_key`` and/or ``field_key``.
        """
        stmt = (
            select(ClaimVersion)
            .join(Claim, ClaimVersion.claim_id == Claim.id)
            .where(
                Claim.workspace_id == ctx.workspace_id,
                ClaimVersion.visibility_status == "eligible",
            )
        )
        if subject_key is not None:
            stmt = stmt.where(Claim.subject_key == subject_key)
        if field_key is not None:
            stmt = stmt.where(Claim.field_key == field_key)

        return list(self._session.scalars(stmt).all())

    def append_claim_version(
        self,
        ctx: WorkspaceContext,
        subject_key: str,
        field_key: str,
        value: str,
        source_id: str,
    ) -> ClaimVersion:
        """Append immutable evidence to a workspace-scoped claim.

        The caller owns the transaction. This method does not commit,
        activate a generation, or assign trusted status to evidence.
        """
        if (
            not isinstance(subject_key, str)
            or not subject_key.strip()
            or len(subject_key) > 150
        ):
            raise ValueError("Invalid subject key.")

        if (
            not isinstance(field_key, str)
            or not field_key.strip()
            or len(field_key) > 100
        ):
            raise ValueError("Invalid field key.")

        if not isinstance(value, str) or not value.strip() or len(value) > 16384:
            raise ValueError("Invalid claim value.")

        if not isinstance(source_id, str) or not source_id:
            raise ValueError("A source ID is required.")

        # Always acquire the workspace lock first. This also
        # serializes concurrent creation of the same claim.
        ws = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        # A source must belong to this workspace. Legacy global
        # sources with NULL ownership are deliberately rejected.
        source = self._session.scalar(
            select(Source)
            .where(Source.id == source_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if source is None or source.workspace_id != ws.id:
            raise CrossWorkspaceError("Source is unavailable in this workspace.")

        # The same (subject, field) pair identifies one claim
        # inside a workspace.
        claim = self.get_or_create_claim(
            ctx,
            subject_key,
            field_key,
        )

        # Claim lock and workspace lock serialize version numbering.
        claim = self._session.scalar(
            select(Claim)
            .where(
                Claim.id == claim.id,
                Claim.workspace_id == ws.id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        assert claim is not None

        current_number = self._session.scalar(
            select(func.max(ClaimVersion.version_number)).where(
                ClaimVersion.claim_id == claim.id
            )
        )

        next_number = (current_number or 0) + 1

        version = ClaimVersion(
            claim_id=claim.id,
            version_number=next_number,
            value=value,
            source_id=source.id,
            trust_status=source.trust_status,
            visibility_status=(
                "quarantined" if source.trust_status == "disputed" else "eligible"
            ),
        )

        self._session.add(version)
        self._session.flush()
        self._provenance.record_edge(
            ctx.workspace_id,
            "source",
            source.id,
            "claim_version",
            version.id,
            "extracted_from",
        )
        return version

    def get_active_versions(
        self,
        ctx: WorkspaceContext,
        subject_key: str | None = None,
        field_key: str | None = None,
        sandbox_mode: bool = False,
    ) -> list[ClaimVersion]:
        """Return trusted versions from the active generation only.

        Does not include unactivated, quarantined, superseded,
        unverified, or disputed evidence.

        The caller owns the database transaction.
        Retrieval provenance will be recorded in B2.4.
        """
        if sandbox_mode:
            from app.memory.sandbox import require_sandbox_boundary

            require_sandbox_boundary(self._session, ctx)
        if subject_key is not None and (
            not isinstance(subject_key, str) or not subject_key.strip()
        ):
            raise ValueError("Invalid subject filter.")

        if field_key is not None and (
            not isinstance(field_key, str) or not field_key.strip()
        ):
            raise ValueError("Invalid field filter.")

        # Shared workspace lock coordinates with gateway activation
        # and quarantine, which obtain exclusive workspace locks.
        ws = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )

        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        if ws.active_generation_id is None:
            return []

        generation = self._session.scalar(
            select(MemoryGeneration)
            .where(
                MemoryGeneration.id == ws.active_generation_id,
                MemoryGeneration.workspace_id == ws.id,
                MemoryGeneration.state == "active",
            )
            .execution_options(populate_existing=True)
        )

        if generation is None:
            return []

        stmt = (
            select(ClaimVersion, Source)
            .join(
                GenerationClaimVersion,
                GenerationClaimVersion.version_id == ClaimVersion.id,
            )
            .join(
                Claim,
                Claim.id == ClaimVersion.claim_id,
            )
            .join(
                Source,
                Source.id == ClaimVersion.source_id,
            )
            .where(
                GenerationClaimVersion.generation_id == generation.id,
                GenerationClaimVersion.workspace_id == ws.id,
                GenerationClaimVersion.claim_id == Claim.id,
                Claim.workspace_id == ws.id,
                ClaimVersion.visibility_status == "eligible",
            )
            .order_by(
                Claim.subject_key,
                Claim.field_key,
                ClaimVersion.version_number,
            )
            .execution_options(populate_existing=True)
        )

        if subject_key is not None:
            stmt = stmt.where(Claim.subject_key == subject_key)

        if field_key is not None:
            stmt = stmt.where(Claim.field_key == field_key)

        results = []

        for version, source in self._session.execute(stmt):
            # Legacy source ownership can be NULL.
            # New workspace-owned sources must match.
            if source.workspace_id not in (None, ws.id):
                continue

            if version.trust_status not in (
                "verified",
                "provisional",
            ):
                continue

            if source.trust_status not in (
                "verified",
                "provisional",
            ):
                continue

            if (
                version.trust_status == "provisional"
                or source.trust_status == "provisional"
            ) and not sandbox_mode:
                continue

            results.append(version)

        return results

    def retrieve_with_provenance(
        self,
        ctx: WorkspaceContext,
        run_id: str,
        query: str,
        subject_key: str | None = None,
        field_key: str | None = None,
        sandbox_mode: bool = False,
    ) -> MemoryRetrievalResult:
        """Read active memory and record exactly what was returned.

        The returned result is an immutable snapshot. The retrieval
        event is only durable when the caller commits the transaction.
        """
        if not isinstance(run_id, str) or not run_id.strip() or len(run_id) > 100:
            raise ValueError("Invalid agent run ID.")

        if not isinstance(query, str) or not query.strip() or len(query) > 4096:
            raise ValueError("Invalid retrieval query.")

        # This method locks the workspace in get_active_versions().
        # Gateway activation/quarantine must follow the same
        # workspace-first locking discipline.
        versions = self.get_active_versions(
            ctx,
            subject_key=subject_key,
            field_key=field_key,
            sandbox_mode=sandbox_mode,
        )

        ws = self._session.get(
            MemoryWorkspace,
            ctx.workspace_id,
            populate_existing=True,
        )
        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        generation_id = ws.active_generation_id

        snapshots = []
        for version in versions:
            claim = self._session.get(Claim, version.claim_id)
            if claim is None or claim.workspace_id != ws.id:
                raise CrossWorkspaceError(
                    "Retrieval evidence belongs to another workspace."
                )

            snapshots.append(
                RetrievedMemory(
                    version_id=version.id,
                    claim_id=claim.id,
                    source_id=version.source_id,
                    subject_key=claim.subject_key,
                    field_key=claim.field_key,
                    value=version.value,
                    version_number=version.version_number,
                )
            )

        event = RetrievalEvent(
            workspace_id=ws.id,
            generation_id=generation_id,
            run_id=run_id,
            query=query,
            retrieved_version_ids=[item.version_id for item in snapshots],
        )

        self._session.add(event)
        self._session.flush()
        for item in snapshots:
            self._provenance.record_edge(
                ws.id,
                "claim_version",
                item.version_id,
                "retrieval",
                event.id,
                "retrieved_in",
            )

        return MemoryRetrievalResult(
            retrieval_event_id=event.id,
            workspace_id=ws.id,
            generation_id=generation_id,
            run_id=run_id,
            memories=tuple(snapshots),
        )

    def record_agent_decision(
        self,
        ctx: WorkspaceContext,
        run_id: str,
        retrieval_event_id: str,
        output: str,
    ) -> AgentDecision:
        """Append an agent decision linked to a retrieval event.

        The retrieval must belong to the same workspace and run.
        A historical retrieval remains valid evidence even if its
        generation has since been retired or quarantined.

        The caller owns commit/rollback. Authentication belongs to
        the trusted agent API layer, not this method.
        """
        if not isinstance(run_id, str) or not run_id.strip() or len(run_id) > 100:
            raise ValueError("Invalid run ID.")

        if not isinstance(retrieval_event_id, str) or not retrieval_event_id.strip():
            raise ValueError("A retrieval event ID is required.")

        if not isinstance(output, str) or not output.strip() or len(output) > 16384:
            raise ValueError("Invalid agent decision output.")

        ws = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )

        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        retrieval = self._session.scalar(
            select(RetrievalEvent).where(
                RetrievalEvent.id == retrieval_event_id,
                RetrievalEvent.workspace_id == ws.id,
            )
        )

        if retrieval is None:
            raise CrossWorkspaceError(
                "Retrieval event is unavailable in this workspace."
            )

        if retrieval.run_id != run_id:
            raise ValueError("Decision run ID does not match the retrieval run.")

        decision = AgentDecision(
            run_id=run_id,
            retrieval_event_id=retrieval.id,
            output=output,
        )

        self._session.add(decision)
        self._session.flush()
        self._provenance.record_edge(
            ws.id,
            "retrieval",
            retrieval.id,
            "decision",
            decision.id,
            "informed_decision",
        )

        return decision

    # ------------------------------------------------------------------
    # Generation operations
    # ------------------------------------------------------------------

    def create_candidate_generation(
        self,
        ctx: WorkspaceContext,
        version_ids: list[str],
    ) -> MemoryGeneration:
        """Build a new candidate generation from a list of version IDs.

        All versions must belong to claims owned by ``ctx.workspace_id``.
        Raises ``CrossWorkspaceError`` if any version belongs to a different
        workspace.

        Parameters
        ----------
        ctx:
            Resolved workspace context.
        version_ids:
            Explicit list of ``ClaimVersion.id`` values to include.

        Returns
        -------
        MemoryGeneration
            The new candidate generation (not yet active).
        """
        # Validate that every version belongs to this workspace.
        for vid in version_ids:
            version = self._session.get(ClaimVersion, vid)
            if version is None:
                raise ValueError(f"ClaimVersion '{vid}' not found.")

            claim = self._session.get(Claim, version.claim_id)
            if claim is None or claim.workspace_id != ctx.workspace_id:
                raise CrossWorkspaceError(
                    f"ClaimVersion '{vid}' belongs to a different workspace."
                )

        workspace = self._session.get(MemoryWorkspace, ctx.workspace_id)
        if workspace is None:
            raise WorkspaceNotFoundError(f"Workspace '{ctx.workspace_id}' not found.")

        generation = MemoryGeneration(
            workspace_id=ctx.workspace_id,
            state="candidate",
            base_revision=workspace.revision,
        )
        self._session.add(generation)
        self._session.flush()

        for vid in version_ids:
            version = self._session.get(ClaimVersion, vid)
            assert version is not None  # validated above
            self._session.add(
                GenerationClaimVersion(
                    generation_id=generation.id,
                    workspace_id=ctx.workspace_id,
                    claim_id=version.claim_id,
                    version_id=vid,
                )
            )

        self._session.flush()
        for vid in version_ids:
            self._provenance.record_edge(
                ctx.workspace_id,
                "claim_version",
                vid,
                "generation",
                generation.id,
                "included_in",
            )
        return generation

    def activate_generation(
        self,
        ctx: WorkspaceContext,
        generation_id: str,
        source_trust: TrustLevel,
        authorized_approval: bool = False,
        sandbox_mode: bool = False,
    ) -> MemoryWorkspace:
        """Atomically stage activation of a current candidate.

        The caller owns the Session transaction and must commit or
        roll back the entire operation. No commit occurs here.
        """
        if sandbox_mode:
            from app.memory.sandbox import require_sandbox_boundary

            require_sandbox_boundary(self._session, ctx)
        decision = self._policy.evaluate(
            MemoryPolicyContext(
                operation=Operation.ACTIVATE,
                source_trust=source_trust,
                authorized_approval=authorized_approval,
                sandbox_mode=sandbox_mode,
            )
        )
        if not decision.allowed:
            raise PolicyDeniedError(decision.reason)

        # Lock and refresh the workspace before reading its revision.
        ws = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError(
                "Workspace context does not match the database."
            )

        generation = self._session.scalar(
            select(MemoryGeneration)
            .where(MemoryGeneration.id == generation_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if generation is None:
            raise ValueError("Candidate generation not found.")

        if generation.workspace_id != ws.id:
            raise CrossWorkspaceError("Candidate belongs to another workspace.")

        if (
            self._session.scalar(
                select(RecoveryJob.id)
                .where(RecoveryJob.candidate_generation_id == generation.id)
                .limit(1)
            )
            is not None
        ):
            raise PolicyDeniedError(
                "Recovery candidates cannot be activated before Phase F verification is implemented."
            )

        if generation.state != "candidate":
            raise ValueError("Only candidate generations can be activated.")

        if generation.base_revision is None:
            raise StaleWorkspaceError(
                "Candidate has no recorded base revision; rebuild it."
            )

        if generation.base_revision != ws.revision:
            raise StaleWorkspaceError(
                "Candidate is stale: "
                f"base revision {generation.base_revision}, "
                f"current revision {ws.revision}."
            )

        # Lock the candidate membership before validating its evidence.
        memberships = self._session.scalars(
            select(GenerationClaimVersion)
            .where(GenerationClaimVersion.generation_id == generation.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()

        for membership in memberships:
            version = self._session.scalar(
                select(ClaimVersion)
                .where(ClaimVersion.id == membership.version_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if version is None:
                raise ValueError("Candidate references missing evidence.")

            if (
                membership.workspace_id != ws.id
                or membership.claim_id != version.claim_id
            ):
                raise CrossWorkspaceError("Candidate membership ownership mismatch.")

            if version.visibility_status != "eligible":
                raise PolicyDeniedError(
                    "Candidate contains quarantined or superseded evidence."
                )

            if version.trust_status not in ("verified", "provisional"):
                raise PolicyDeniedError("Candidate contains untrusted evidence.")

            source = self._session.scalar(
                select(Source)
                .where(Source.id == version.source_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if source is None:
                raise PolicyDeniedError("Source evidence is missing.")

            if source.trust_status in ("unverified", "disputed"):
                raise PolicyDeniedError(
                    "Candidate references an untrusted or disputed source."
                )

            if (
                version.trust_status == "provisional"
                or source.trust_status == "provisional"
            ) and not sandbox_mode:
                raise PolicyDeniedError("Provisional evidence requires sandbox mode.")

        if ws.active_generation_id is not None:
            previous = self._session.get(MemoryGeneration, ws.active_generation_id)
            if previous is not None and previous.state == "active":
                previous.state = "retired"

        generation.state = "active"
        ws.active_generation_id = generation.id
        ws.revision += 1

        # Atomicity is finalized by the caller's transaction commit.
        self._session.flush()
        return ws

    def _lock_security_workspace(self, ctx: WorkspaceContext) -> MemoryWorkspace:
        ws = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if ws is None or ws.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")
        return ws

    def _record_security_change(
        self,
        ws: MemoryWorkspace,
        actor: AuthorizationContext,
        operation: str,
        target_id: str,
        old_status: str,
        new_status: str,
        reason: str,
    ) -> None:
        self._session.add(
            MemorySecurityAudit(
                workspace_id=ws.id,
                actor_id=actor.actor_id,
                actor_role=actor.role.value,
                operation=operation,
                target_id=target_id,
                old_status=old_status,
                new_status=new_status,
                reason=reason,
                policy_version=POLICY_VERSION,
            )
        )

    def _invalidate_active_generation(self, ws: MemoryWorkspace) -> None:
        if ws.active_generation_id is not None:
            previous = self._session.get(MemoryGeneration, ws.active_generation_id)
            if previous is not None and previous.state == "active":
                previous.state = "retired"
            ws.active_generation_id = None

    def set_claim_visibility(
        self,
        ctx: WorkspaceContext,
        version_id: str,
        status: str,
        actor: AuthorizationContext,
        reason: str,
    ) -> ClaimVersion:
        """Authorized quarantine or release of a claim version."""
        if status not in {"eligible", "quarantined"}:
            raise ValueError("Unsupported visibility transition.")
        if not reason.strip():
            raise ValueError("A review reason is required.")

        allowed_roles = (
            frozenset({ActorRole.REVIEWER})
            if status == "eligible"
            else frozenset(
                {
                    ActorRole.REVIEWER,
                    ActorRole.RECOVERY_SERVICE,
                }
            )
        )
        require_authorization(actor, ctx.workspace_id, allowed_roles)

        ws = self._lock_security_workspace(ctx)

        version = self._session.scalar(
            select(ClaimVersion)
            .join(Claim, Claim.id == ClaimVersion.claim_id)
            .where(
                ClaimVersion.id == version_id,
                Claim.workspace_id == ws.id,
            )
            .with_for_update(of=ClaimVersion)
            .execution_options(populate_existing=True)
        )
        if version is None:
            raise CrossWorkspaceError("Claim version is unavailable in this workspace.")

        old_status = version.visibility_status
        if old_status == status:
            raise ValueError("Claim version already has this status.")

        if status == "eligible":
            source = self._session.get(Source, version.source_id)
            if (
                version.trust_status != "verified"
                or source is None
                or source.trust_status != "verified"
                or old_status != "quarantined"
            ):
                raise PolicyDeniedError(
                    "Release requires verified source and claim evidence."
                )

        version.visibility_status = status

        if status == "quarantined":
            # Fail closed: retire active memory, which may depend
            # on this version. Future recovery rebuilds a candidate.
            self._invalidate_active_generation(ws)

        ws.revision += 1
        self._record_security_change(
            ws,
            actor,
            "set_claim_visibility",
            version.id,
            old_status,
            status,
            reason,
        )
        self._session.flush()
        return version

    def review_source_trust(
        self,
        ctx: WorkspaceContext,
        source_id: str,
        status: str,
        actor: AuthorizationContext,
        reason: str,
        evidence_reference: str,
    ) -> Source:
        """Reviewer-authorized source trust assessment.

        Source records are globally shared in the existing schema.
        Until sources are workspace-owned, a source referenced by
        multiple workspaces cannot be reviewed using this method.
        """
        if status not in {"verified", "disputed"}:
            raise ValueError("Unsupported source trust transition.")
        if not reason.strip() or not evidence_reference.strip():
            raise ValueError("Review reason and evidence reference are required.")

        require_authorization(
            actor,
            ctx.workspace_id,
            frozenset({ActorRole.REVIEWER}),
        )
        ws = self._lock_security_workspace(ctx)

        linked_workspace_ids = set(
            self._session.scalars(
                select(Claim.workspace_id)
                .join(
                    ClaimVersion,
                    ClaimVersion.claim_id == Claim.id,
                )
                .where(ClaimVersion.source_id == source_id)
                .distinct()
            ).all()
        )
        if linked_workspace_ids != {ws.id}:
            raise AuthorizationDeniedError(
                "Source must belong exclusively to this workspace."
            )

        source = self._session.scalar(
            select(Source)
            .where(Source.id == source_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if source is None:
            raise ValueError("Source not found.")

        old_status = source.trust_status
        if old_status == status:
            raise ValueError("Source already has this trust status.")

        source.trust_status = status

        if status == "disputed":
            versions = self._session.scalars(
                select(ClaimVersion)
                .where(ClaimVersion.source_id == source_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
            for version in versions:
                version.visibility_status = "quarantined"
            self._invalidate_active_generation(ws)

        ws.revision += 1
        self._record_security_change(
            ws,
            actor,
            "review_source_trust",
            source.id,
            old_status,
            status,
            f"{reason}; evidence={evidence_reference}",
        )
        self._session.flush()
        return source

    def register_source(
        self,
        ctx: WorkspaceContext,
        filename: str,
        source_type: str,
        content: bytes,
    ) -> Source:
        """Register source metadata with a server-computed SHA-256 digest.

        Does not persist raw document bytes. The caller owns the transaction.
        New sources begin unverified.
        """
        if not isinstance(content, bytes):
            raise TypeError("Source content must be bytes.")

        if not content:
            raise ValueError("Source content cannot be empty.")

        if len(content) > 5 * 1024 * 1024:
            raise ValueError("Source exceeds the 5 MiB registration limit.")

        if (
            not filename
            or len(filename) > 255
            or "/" in filename
            or "\\" in filename
            or any(ord(char) < 32 for char in filename)
        ):
            raise ValueError("Invalid source filename.")

        if source_type not in {"document", "observation"}:
            raise ValueError("Unsupported source type.")

        workspace = self._session.get(
            MemoryWorkspace,
            ctx.workspace_id,
            populate_existing=True,
        )
        if workspace is None or workspace.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        digest = sha256(content).hexdigest()

        existing = self._session.scalar(
            select(Source).where(
                Source.workspace_id == workspace.id,
                Source.sha256 == digest,
            )
        )
        if existing is not None:
            return existing

        source = Source(
            workspace_id=workspace.id,
            filename=filename,
            source_type=source_type,
            sha256=digest,
            trust_status="unverified",
        )

        self._session.add(source)
        self._session.flush()
        return source
