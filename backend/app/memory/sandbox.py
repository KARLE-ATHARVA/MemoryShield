"""Strictly local simulation support for Phase C contamination exercises.

This module has no API route and refuses to operate unless an explicit test
environment switch is set.  It admits *provisional*, never verified, evidence
only into a separately named sandbox workspace.  Production activation still
uses the ordinary gateway policy unchanged.
"""

from __future__ import annotations

import os

from sqlalchemy.orm import Session

from app.agents.procurepilot import AgentRunResult, ProcurePilotAgent
from app.database.models import Claim, ClaimVersion, MemorySecurityAudit, Source
from app.intelligence.ollama_client import OllamaClient
from app.memory.gateway import CrossWorkspaceError, MemoryGateway, WorkspaceContext
from app.memory.policy import POLICY_VERSION, TrustLevel


class SandboxBoundaryError(PermissionError):
    """Raised when a caller tries to use the simulation outside its boundary."""


def require_sandbox_boundary(session: Session, ctx: WorkspaceContext) -> None:
    """Require the real connected database to be the designated test database."""
    if os.environ.get("MEMORYSHIELD_TEST_SANDBOX") != "1":
        raise SandboxBoundaryError("Phase C sandbox is disabled.")
    if os.environ.get("ENVIRONMENT") != "test":
        raise SandboxBoundaryError("Phase C sandbox requires the test environment.")
    if not ctx.workspace_key.startswith("sandbox-"):
        raise SandboxBoundaryError("Sandbox workspace key is required.")
    try:
        connection = session.connection()
        if connection.dialect.name != "postgresql":
            raise SandboxBoundaryError("Phase C sandbox requires PostgreSQL.")
        database_name = connection.exec_driver_sql(
            "SELECT current_database()"
        ).scalar_one()
    except SandboxBoundaryError:
        raise
    except Exception as exc:
        raise SandboxBoundaryError("Unable to verify the sandbox database.") from exc
    if database_name != "memoryshield_test":
        raise SandboxBoundaryError("Phase C sandbox requires memoryshield_test.")


class ContaminationSandbox:
    """Test-only admission boundary for a persistently stored unsafe snapshot."""

    ENVIRONMENT_SWITCH = "MEMORYSHIELD_TEST_SANDBOX"
    WORKSPACE_PREFIX = "sandbox-"

    def __init__(self, session: Session) -> None:
        self._session = session
        self._gateway = MemoryGateway(session)

    def _require_boundary(self, ctx: WorkspaceContext) -> None:
        """Fail closed unless running against the isolated test database."""
        require_sandbox_boundary(self._session, ctx)

    def admit_provisional_snapshot(
        self, ctx: WorkspaceContext, version_ids: list[str]
    ) -> str:
        """Create the auditable isolated snapshot; no source trust is changed."""
        self._require_boundary(ctx)
        if not version_ids:
            raise ValueError("Sandbox admission requires persisted evidence.")
        saw_provisional = False
        for version_id in version_ids:
            version = self._session.get(ClaimVersion, version_id)
            if version is None:
                raise ValueError("Sandbox evidence version does not exist.")
            claim = self._session.get(Claim, version.claim_id)
            source = self._session.get(Source, version.source_id)
            if (
                claim is None
                or source is None
                or claim.workspace_id != ctx.workspace_id
                or source.workspace_id != ctx.workspace_id
            ):
                raise CrossWorkspaceError(
                    "Sandbox evidence belongs to another workspace."
                )
            if version.trust_status == source.trust_status == "provisional":
                saw_provisional = True
            elif (
                version.trust_status != "verified" or source.trust_status != "verified"
            ):
                raise SandboxBoundaryError(
                    "Sandbox snapshots require verified or provisional evidence."
                )

        if not saw_provisional:
            raise SandboxBoundaryError(
                "Sandbox admission requires provisional evidence."
            )

        generation = self._gateway.create_candidate_generation(ctx, version_ids)
        self._gateway.activate_generation(
            ctx,
            generation.id,
            source_trust=TrustLevel.PROVISIONAL,
            sandbox_mode=True,
        )
        self._session.add(
            MemorySecurityAudit(
                workspace_id=ctx.workspace_id,
                actor_id="phase-c-sandbox",
                actor_role="test_sandbox",
                operation="sandbox_unsafe_admission",
                target_id=generation.id,
                old_status="candidate",
                new_status="active",
                reason="Explicit isolated simulation of provisional memory admission.",
                policy_version=POLICY_VERSION,
            )
        )
        self._session.flush()
        return generation.id

    def run_agent(
        self,
        ctx: WorkspaceContext,
        question: str,
        ollama_client: OllamaClient | None = None,
    ) -> AgentRunResult:
        self._require_boundary(ctx)
        return ProcurePilotAgent(self._session, ollama_client).run(
            ctx, question, _sandbox_mode=True
        )
