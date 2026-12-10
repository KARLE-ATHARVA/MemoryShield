"""Authenticated agent-facing memory APIs.

Agents can retrieve active memory, record decisions, and inspect
their own retrieval metadata. No review or recovery privileges
are exposed here.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    MemoryGeneration,
    MemoryWorkspace,
    RetrievalEvent,
)
from app.database.phase_f_connections import PhaseFConnectionError, agent_session
from app.database.session import SessionLocal
from app.memory.agent_auth import (
    AgentAuthenticationError,
    AgentConfigurationError,
    AgentCredentialRegistry,
    AgentPrincipal,
)
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
    WorkspaceNotFoundError,
)

router = APIRouter(prefix="/api/memory", tags=["Agent Memory"])
bearer = HTTPBearer(auto_error=False)


def get_db():
    """Provide a request-scoped transaction-owning database session."""
    with SessionLocal() as session:
        yield session


def authenticate_agent(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)] = None,
) -> AgentPrincipal:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        registry = AgentCredentialRegistry.from_environment()
        return registry.authenticate(credentials.credentials)
    except AgentConfigurationError as exc:
        raise HTTPException(
            status_code=503,
            detail="Agent authentication service unavailable.",
        ) from exc
    except AgentAuthenticationError as exc:
        raise HTTPException(
            status_code=401,
            detail="Invalid agent credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_agent_db(
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
):
    """Open only the authenticated agent's dedicated restricted login."""
    try:
        with agent_session(principal.agent_id) as session:
            yield session
    except PhaseFConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="Agent database unavailable."
        ) from exc


def authorized_workspace(
    principal: AgentPrincipal,
    workspace_key: str,
) -> str:
    """Check server-derived permissions, not client-provided roles."""
    if workspace_key not in principal.workspace_keys:
        raise HTTPException(
            status_code=403,
            detail="Workspace access denied.",
        )
    return workspace_key


def _resolve_workspace(gateway: MemoryGateway, workspace_key: str):
    try:
        return gateway.resolve_workspace(workspace_key)
    except WorkspaceNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail="Workspace not found.",
        ) from exc


class RetrieveRequest(BaseModel):
    workspace_key: str = Field(min_length=1, max_length=100)
    run_id: str = Field(min_length=1, max_length=100)
    query: str = Field(min_length=1, max_length=4096)
    subject_key: str | None = Field(default=None, min_length=1, max_length=150)
    field_key: str | None = Field(default=None, min_length=1, max_length=100)


class DecisionRequest(BaseModel):
    workspace_key: str = Field(min_length=1, max_length=100)
    run_id: str = Field(min_length=1, max_length=100)
    retrieval_event_id: str = Field(min_length=1, max_length=36)
    output: str = Field(min_length=1, max_length=16384)


@router.post("/retrieve")
def retrieve_memory(
    request: RetrieveRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
    db: Annotated[Session, Depends(get_agent_db)],
):
    authorized_workspace(principal, request.workspace_key)

    gateway = MemoryGateway(db)
    ctx = _resolve_workspace(gateway, request.workspace_key)

    try:
        result = gateway.retrieve_with_provenance(
            ctx,
            run_id=request.run_id,
            query=request.query,
            subject_key=request.subject_key,
            field_key=request.field_key,
            sandbox_mode=False,
        )

        response = {
            "retrieval_event_id": result.retrieval_event_id,
            "workspace_key": request.workspace_key,
            "generation_id": result.generation_id,
            "run_id": result.run_id,
            "memories": [asdict(memory) for memory in result.memories],
        }

        # The retrieval event must be durable before sending its ID.
        db.commit()
        return response
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (CrossWorkspaceError, WorkspaceNotFoundError) as exc:
        db.rollback()
        raise HTTPException(status_code=403, detail="Access denied.") from exc
    except Exception:
        db.rollback()
        raise


@router.post("/decisions", status_code=201)
def record_decision(
    request: DecisionRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
    db: Annotated[Session, Depends(get_agent_db)],
):
    authorized_workspace(principal, request.workspace_key)

    gateway = MemoryGateway(db)
    ctx = _resolve_workspace(gateway, request.workspace_key)

    try:
        decision = gateway.record_agent_decision(
            ctx,
            run_id=request.run_id,
            retrieval_event_id=request.retrieval_event_id,
            output=request.output,
        )
        response = {
            "decision_id": decision.id,
            "run_id": decision.run_id,
            "retrieval_event_id": decision.retrieval_event_id,
        }
        db.commit()
        return response
    except CrossWorkspaceError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail="Retrieval not found.") from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        db.rollback()
        raise


@router.get("/workspaces/{workspace_key}/generations/active")
def get_active_generation(
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
    db: Annotated[Session, Depends(get_agent_db)],
):
    authorized_workspace(principal, workspace_key)

    gateway = MemoryGateway(db)
    ctx = _resolve_workspace(gateway, workspace_key)

    ws = db.scalar(
        select(MemoryWorkspace).where(
            MemoryWorkspace.id == ctx.workspace_id,
        )
    )

    if ws is None or ws.active_generation_id is None:
        return {
            "workspace_key": workspace_key,
            "generation_id": None,
            "revision": ws.revision if ws is not None else None,
        }

    generation = db.scalar(
        select(MemoryGeneration).where(
            MemoryGeneration.id == ws.active_generation_id,
            MemoryGeneration.workspace_id == ctx.workspace_id,
            MemoryGeneration.state == "active",
        )
    )

    return {
        "workspace_key": workspace_key,
        "generation_id": generation.id if generation is not None else None,
        "revision": ws.revision,
    }


@router.get("/retrievals/{retrieval_id}")
def get_retrieval_metadata(
    retrieval_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
    db: Annotated[Session, Depends(get_agent_db)],
):
    authorized_workspace(principal, workspace_key)

    gateway = MemoryGateway(db)
    ctx = _resolve_workspace(gateway, workspace_key)

    event = db.scalar(
        select(RetrievalEvent).where(
            RetrievalEvent.id == retrieval_id,
            RetrievalEvent.workspace_id == ctx.workspace_id,
        )
    )

    if event is None:
        raise HTTPException(status_code=404, detail="Retrieval not found.")

    return {
        "retrieval_event_id": event.id,
        "workspace_key": workspace_key,
        "generation_id": event.generation_id,
        "run_id": event.run_id,
        "retrieved_version_ids": event.retrieved_version_ids,
    }
