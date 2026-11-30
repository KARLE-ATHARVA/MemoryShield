"""Authenticated ProcurePilot agent API.

Provides a single endpoint for running the ProcurePilot supplier
assistant. Authentication and workspace authorization follow the
same trusted credential system as the memory APIs.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.agents.procurepilot import ProcurePilotAgent
from app.api.memory import (
    _resolve_workspace,
    authenticate_agent,
    authorized_workspace,
    get_db,
)
from app.intelligence.ollama_client import OllamaUnavailableError
from app.memory.agent_auth import AgentPrincipal
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
    WorkspaceNotFoundError,
)

router = APIRouter(prefix="/api/agent", tags=["ProcurePilot"])


class AgentRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_key: str = Field(min_length=1, max_length=100)
    question: str = Field(min_length=1, max_length=2048)
    subject_key: str | None = Field(default=None, min_length=1, max_length=150)
    field_key: str | None = Field(default=None, min_length=1, max_length=100)


class AgentRunResponse(BaseModel):
    run_id: str
    workspace_id: str
    question: str
    answer: str
    retrieval_event_id: str
    decision_id: str
    retrieved_version_ids: list[str]
    generation_id: str | None
    model_used: str


@router.post("/run", response_model=AgentRunResponse, status_code=200)
def run_agent(
    request: AgentRunRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_agent)],
    db: Annotated[Session, Depends(get_db)],
) -> AgentRunResponse:
    """Run one ProcurePilot agent session."""

    authorized_workspace(principal, request.workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), request.workspace_key)

    try:
        agent = ProcurePilotAgent(session=db)
        result = agent.run(
            ctx=ctx,
            question=request.question,
            subject_key=request.subject_key,
            field_key=request.field_key,
        )
        db.commit()

        return AgentRunResponse(
            run_id=result.run_id,
            workspace_id=result.workspace_id,
            question=result.question,
            answer=result.answer,
            retrieval_event_id=result.retrieval_event_id,
            decision_id=result.decision_id,
            retrieved_version_ids=result.retrieved_version_ids,
            generation_id=result.generation_id,
            model_used=result.model_used,
        )

    except OllamaUnavailableError as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="AI model service is temporarily unavailable.",
        ) from exc
    except (WorkspaceNotFoundError, CrossWorkspaceError) as exc:
        db.rollback()
        raise HTTPException(status_code=403, detail="Access denied.") from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        db.rollback()
        raise
