"""Bounded, workspace-authorized Phase D investigation APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.memory import (
    _resolve_workspace,
    authorized_workspace,
    bearer,
    get_db,
)
from app.forensics.investigation import InvestigationError, InvestigationService
from app.memory.agent_auth import (
    AgentAuthenticationError,
    AgentConfigurationError,
    AgentCredentialRegistry,
    AgentPrincipal,
)
from app.memory.gateway import MemoryGateway
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    AuthorizationDeniedError,
)

router = APIRouter(prefix="/api/investigations", tags=["Forensics"])


class ReviewerRegistry(AgentCredentialRegistry):
    """Separate server-managed reviewer credentials; agent tokens grant no access."""

    ENV_NAME = "MEMORYSHIELD_REVIEWER_CREDENTIALS_JSON"


def authenticate_reviewer(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)] = None,
) -> AgentPrincipal:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Reviewer authentication required.")
    try:
        return ReviewerRegistry.from_environment().authenticate(credentials.credentials)
    except AgentConfigurationError as exc:
        raise HTTPException(
            status_code=503, detail="Reviewer authentication unavailable."
        ) from exc
    except AgentAuthenticationError as exc:
        raise HTTPException(
            status_code=401, detail="Invalid reviewer credentials."
        ) from exc


class CreateRequest(BaseModel):
    workspace_key: str = Field(min_length=1, max_length=100)
    suspect_node_type: str = Field(min_length=1, max_length=50)
    suspect_node_id: str = Field(min_length=1, max_length=36)
    reason: str = Field(min_length=1, max_length=4096)


class TraceRequest(BaseModel):
    direction: str = Field(pattern="^(upstream|downstream)$")
    max_depth: int = Field(default=8, ge=0, le=32)
    max_results: int = Field(default=200, ge=1, le=1000)


def _result(result):
    return {
        "investigation_id": result.incident.id,
        "workspace_id": result.incident.workspace_id,
        "direction": result.direction,
        "suspect_node": {
            "type": result.incident.suspect_node_type,
            "id": result.incident.suspect_node_id,
        },
        "nodes": [
            {
                "type": n.node_type,
                "id": n.node_id,
                "classification": result.classifications[f"{n.node_type}:{n.node_id}"],
                "metadata": (result.evidence_metadata or {}).get(
                    f"{n.node_type}:{n.node_id}", {}
                ),
            }
            for n in result.nodes
        ],
        "edges": [
            {
                "id": e.id,
                "parent_type": e.parent_type,
                "parent_id": e.parent_id,
                "child_type": e.child_type,
                "child_id": e.child_id,
                "relationship_type": e.relationship_type,
                "evidence_kind": "recorded_dependency_edge",
                "validation": "inconsistent"
                if any(issue["edge_id"] == e.id for issue in result.evidence_issues)
                else "validated",
            }
            for e in result.edges
        ],
        "truncated": result.truncated,
        "evidence_issues": result.evidence_issues,
        "retrieval_generations": result.retrieval_generations,
        "relational_associations": [
            {
                "parent_type": "generation",
                "parent_id": item["generation_id"],
                "child_type": "retrieval",
                "child_id": item["retrieval_id"],
                "relationship_type": "retrieval_used_generation",
                "evidence_kind": "foreign_key",
            }
            for item in result.retrieval_generations
            if item["generation_id"]
        ],
        "impact_summary": {
            "counts": {
                category: list(result.classifications.values()).count(category)
                for category in (
                    "CONFIRMED_RECORDED_DEPENDENCY",
                    "POSSIBLE_IMPACT",
                    "UNAFFECTED",
                    "UNKNOWN_INSUFFICIENT_EVIDENCE",
                )
            },
            "complete": not result.truncated and not result.evidence_issues,
            "scope": "Recorded dependency edges reachable in the requested direction and bounds; completeness does not cover unrecorded or legacy relationships.",
            "source_ids": [n.node_id for n in result.nodes if n.node_type == "source"],
            "claim_version_ids": [
                n.node_id for n in result.nodes if n.node_type == "claim_version"
            ],
            "generation_ids": sorted(
                {n.node_id for n in result.nodes if n.node_type == "generation"}
                | {
                    item["generation_id"]
                    for item in result.retrieval_generations
                    if item["generation_id"]
                }
            ),
            "retrieval_ids": [
                n.node_id for n in result.nodes if n.node_type == "retrieval"
            ],
            "decision_ids": [
                n.node_id for n in result.nodes if n.node_type == "decision"
            ],
            "explanation": "Recorded links show exposure or association, not proven behavioral causation. Unevaluated records are not classified as unaffected; missing provenance cannot prove absence of impact.",
        },
    }


@router.get("/{incident_id}/retrievals/{retrieval_id}/exposure")
def evaluate_exposure(
    incident_id: str,
    retrieval_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    authorized_workspace(principal, workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), workspace_key)
    try:
        return InvestigationService(db).evaluate_retrieval(
            ctx, incident_id, retrieval_id
        )
    except InvestigationError as exc:
        raise HTTPException(
            status_code=404, detail="Investigation or retrieval not found."
        ) from exc


@router.get("/{incident_id}")
def get_case(
    incident_id: str,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    authorized_workspace(principal, workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), workspace_key)
    try:
        incident = InvestigationService(db).get(ctx, incident_id)
    except InvestigationError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found.") from exc
    return {
        "investigation_id": incident.id,
        "workspace_id": incident.workspace_id,
        "suspect_node_type": incident.suspect_node_type,
        "suspect_node_id": incident.suspect_node_id,
        "reason": incident.reason,
        "actor_id": incident.actor_id,
        "status": incident.status,
        "created_at": incident.created_at,
    }


@router.post("", status_code=201)
def create(
    request: CreateRequest,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    authorized_workspace(principal, request.workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), request.workspace_key)
    try:
        incident = InvestigationService(db).create(
            ctx,
            request.suspect_node_type,
            request.suspect_node_id,
            request.reason,
            AuthorizationContext(
                principal.agent_id, ActorRole.REVIEWER, ctx.workspace_id
            ),
        )
        db.commit()
        return {"investigation_id": incident.id, "status": incident.status}
    except AuthorizationDeniedError as exc:
        db.rollback()
        raise HTTPException(
            status_code=403, detail="Investigator authorization required."
        ) from exc
    except InvestigationError as exc:
        db.rollback()
        raise HTTPException(
            status_code=422, detail="Invalid investigation target or reason."
        ) from exc


@router.post("/{incident_id}/trace")
def trace(
    incident_id: str,
    request: TraceRequest,
    workspace_key: str,
    principal: Annotated[AgentPrincipal, Depends(authenticate_reviewer)],
    db: Annotated[Session, Depends(get_db)],
):
    authorized_workspace(principal, workspace_key)
    ctx = _resolve_workspace(MemoryGateway(db), workspace_key)
    try:
        return _result(
            InvestigationService(db).investigate(
                ctx,
                incident_id,
                request.direction,
                request.max_depth,
                request.max_results,
            )
        )
    except InvestigationError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found.") from exc
