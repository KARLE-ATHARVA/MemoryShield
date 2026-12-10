"""Reviewer-only recovery proposal endpoints; candidate activation is absent."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.investigations import authenticate_reviewer
from app.api.memory import _resolve_workspace, authorized_workspace, get_db
from app.database.models import (
    GenerationClaimVersion,
    MemorySecurityAudit,
    RecoveryReport,
    RecoveryVerificationRun,
)
from app.forensics.investigation import InvestigationError
from app.memory.agent_auth import AgentPrincipal
from app.memory.gateway import MemoryGateway
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    AuthorizationDeniedError,
)
from app.recovery.planning import (
    RecoveryPlanner,
    RecoveryPlanningError,
    RecoveryStaleError,
)
from app.recovery.verification import (
    RecoveryActivationError,
    RecoveryVerificationError,
    RecoveryVerificationService,
)

router = APIRouter(prefix="/api/recovery", tags=["Recovery"])
logger = logging.getLogger(__name__)


def _record_failed_attempt(db, ctx, actor, job_id: str, operation: str) -> None:
    """Attempt an audit in a new transaction after the failed operation."""
    try:
        db.rollback()
        RecoveryPlanner(db).record_failure(ctx, job_id, actor, operation)
        db.commit()
    except (
        SQLAlchemyError,
        RecoveryPlanningError,
        InvestigationError,
        AuthorizationDeniedError,
    ):
        db.rollback()
        logger.warning("Recovery failure audit could not be persisted.")


class PlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    workspace_key: str = Field(min_length=1, max_length=100)
    investigation_id: str = Field(min_length=1, max_length=36)
    replacements: dict[str, str] = Field(default_factory=dict, max_length=1000)


def _context(principal, workspace_key, db):
    authorized_workspace(principal, workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), workspace_key)
    return ctx, AuthorizationContext(
        principal.agent_id, ActorRole.REVIEWER, ctx.workspace_id
    )


@router.post("/preview")
def preview(
    request: PlanRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, request.workspace_key, db)
    try:
        return RecoveryPlanner(db).preview(
            ctx, request.investigation_id, actor, replacements=request.replacements
        )
    except (RecoveryPlanningError, InvestigationError) as exc:
        raise HTTPException(
            status_code=422, detail="Recovery preview is unavailable."
        ) from exc


@router.post("/plans", status_code=201)
def create_plan(
    request: PlanRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, request.workspace_key, db)
    try:
        job = RecoveryPlanner(db).create_plan(
            ctx, request.investigation_id, actor, replacements=request.replacements
        )
        result = {"job_id": job.id, "status": job.status, "plan": job.plan}
        db.commit()
        return result
    except (RecoveryPlanningError, InvestigationError, AuthorizationDeniedError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=422, detail="Recovery plan is unavailable."
        ) from exc
    except Exception:
        db.rollback()
        raise


@router.get("/plans/{job_id}")
def get_plan(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, workspace_key, db)
    try:
        job = RecoveryPlanner(db).get_plan(ctx, job_id, actor)
        return {
            "job_id": job.id,
            "status": job.status,
            "plan": job.plan,
            "candidate_generation_id": job.candidate_generation_id,
        }
    except RecoveryStaleError as exc:
        raise HTTPException(
            status_code=409, detail="Recovery candidate is stale."
        ) from exc
    except (RecoveryPlanningError, InvestigationError) as exc:
        raise HTTPException(status_code=404, detail="Recovery plan not found.") from exc


@router.post("/plans/{job_id}/approve")
def approve(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, workspace_key, db)
    try:
        job = RecoveryPlanner(db).approve_plan(ctx, job_id, actor)
        result = {
            "job_id": job.id,
            "status": job.status,
            "candidate_generation_id": job.candidate_generation_id,
        }
        db.commit()
        return result
    except (RecoveryPlanningError, InvestigationError, AuthorizationDeniedError) as exc:
        _record_failed_attempt(db, ctx, actor, job_id, "approve")
        raise HTTPException(
            status_code=409, detail="Recovery approval is unavailable or stale."
        ) from exc
    except Exception:
        _record_failed_attempt(db, ctx, actor, job_id, "approve")
        raise


@router.post("/plans/{job_id}/candidate")
def build_candidate(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, workspace_key, db)
    try:
        candidate = RecoveryPlanner(db).build_candidate(ctx, job_id, actor)
        result = {
            "job_id": job_id,
            "candidate_generation_id": candidate.id,
            "state": candidate.state,
            "activation": "pending Phase F",
        }
        db.commit()
        return result
    except (RecoveryPlanningError, InvestigationError, AuthorizationDeniedError) as exc:
        _record_failed_attempt(db, ctx, actor, job_id, "candidate")
        raise HTTPException(
            status_code=409, detail="Candidate cannot be constructed from this plan."
        ) from exc
    except Exception:
        _record_failed_attempt(db, ctx, actor, job_id, "candidate")
        raise


@router.get("/plans/{job_id}/ledger")
def ledger(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, workspace_key, db)
    try:
        job = RecoveryPlanner(db).get_plan(ctx, job_id, actor)
    except RecoveryStaleError as exc:
        raise HTTPException(
            status_code=409, detail="Recovery candidate is stale."
        ) from exc
    except (RecoveryPlanningError, InvestigationError) as exc:
        raise HTTPException(status_code=404, detail="Recovery plan not found.") from exc
    events = db.scalars(
        select(MemorySecurityAudit)
        .where(
            MemorySecurityAudit.workspace_id == ctx.workspace_id,
            MemorySecurityAudit.target_id == job.id,
        )
        .order_by(MemorySecurityAudit.created_at, MemorySecurityAudit.id)
    ).all()
    members = []
    if job.candidate_generation_id:
        members = list(
            db.scalars(
                select(GenerationClaimVersion.version_id)
                .where(
                    GenerationClaimVersion.workspace_id == ctx.workspace_id,
                    GenerationClaimVersion.generation_id == job.candidate_generation_id,
                )
                .order_by(GenerationClaimVersion.claim_id)
            ).all()
        )
    return {
        "job_id": job.id,
        "status": job.status,
        "candidate_generation_id": job.candidate_generation_id,
        "plan": job.plan,
        "candidate_version_ids": members,
        "events": [
            {
                "id": item.id,
                "actor_id": item.actor_id,
                "actor_role": item.actor_role,
                "operation": item.operation,
                "reason": item.reason,
                "created_at": item.created_at,
            }
            for item in events
        ],
    }


@router.post("/plans/{job_id}/verify")
def verify_candidate(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, workspace_key, db)
    try:
        run = RecoveryVerificationService(db).verify(ctx, job_id, actor)
        db.commit()
        return {
            "verification_id": run.id,
            "decision": run.decision,
            "results": run.results,
        }
    except (RecoveryVerificationError, AuthorizationDeniedError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/plans/{job_id}/verification")
def verification(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, _actor = _context(principal, workspace_key, db)
    run = db.scalar(
        select(RecoveryVerificationRun)
        .where(
            RecoveryVerificationRun.recovery_job_id == job_id,
            RecoveryVerificationRun.workspace_id == ctx.workspace_id,
        )
        .order_by(RecoveryVerificationRun.created_at.desc())
    )
    if run is None:
        raise HTTPException(status_code=404, detail="Verification not found.")
    return {
        "verification_id": run.id,
        "decision": run.decision,
        "results": run.results,
        "fingerprint": run.input_fingerprint,
    }


class ActivationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    workspace_key: str = Field(min_length=1, max_length=100)
    verification_id: str = Field(min_length=1, max_length=36)


@router.post("/plans/{job_id}/activate")
def activate_verified_candidate(
    job_id: str,
    request: ActivationRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, actor = _context(principal, request.workspace_key, db)
    try:
        ws = RecoveryVerificationService(db).activate(
            ctx, job_id, request.verification_id, actor
        )
        db.commit()
        return {
            "job_id": job_id,
            "active_generation_id": ws.active_generation_id,
            "revision": ws.revision,
        }
    except (
        RecoveryActivationError,
        RecoveryVerificationError,
        AuthorizationDeniedError,
    ) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/plans/{job_id}/report")
def report(
    job_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    ctx, _actor = _context(principal, workspace_key, db)
    item = db.scalar(
        select(RecoveryReport).where(
            RecoveryReport.recovery_job_id == job_id,
            RecoveryReport.workspace_id == ctx.workspace_id,
        )
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Recovery report not found.")
    return item.report
