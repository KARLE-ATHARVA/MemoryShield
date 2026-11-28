"""Authenticated API for controlled supplier-document ingestion.

Ingested documents are unverified evidence. This API does not
grant reviewer privileges or activate a memory generation.
"""

from __future__ import annotations

import base64
import binascii
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.memory import (
    authenticate_agent,
    authorized_workspace,
    get_db,
    _resolve_workspace,
)
from app.ingestion.service import SupplierIngestionService
from app.ingestion.supplier_parser import (
    MAX_DOCUMENT_BYTES,
    SupplierDocumentError,
)
from app.memory.agent_auth import AgentPrincipal
from app.memory.gateway import (
    CrossWorkspaceError,
    MemoryGateway,
    WorkspaceNotFoundError,
)

router = APIRouter(
    prefix="/api/memory",
    tags=["Agent Memory Ingestion"],
)


class SupplierIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_key: str = Field(min_length=1, max_length=100)
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(
        min_length=1,
        max_length=90000,
    )


class SupplierIngestResponse(BaseModel):
    workspace_id: str
    source_id: str
    supplier_id: str
    claim_version_ids: list[str]
    newly_created_versions: int
    source_trust_status: str
    activated: bool


@router.post(
    "/ingest",
    response_model=SupplierIngestResponse,
    status_code=201,
)
def ingest_supplier_document(
    request: SupplierIngestRequest,
    principal: Annotated[
        AgentPrincipal,
        Depends(authenticate_agent),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> SupplierIngestResponse:
    """Persist evidence for an authorized workspace."""

    authorized_workspace(
        principal,
        request.workspace_key,
    )

    try:
        content = base64.b64decode(
            request.content_base64,
            validate=True,
        )
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid Base64 document content.",
        ) from exc

    if not content or len(content) > MAX_DOCUMENT_BYTES:
        raise HTTPException(
            status_code=422,
            detail="Document is empty or exceeds the size limit.",
        )

    gateway = MemoryGateway(db)

    ctx = _resolve_workspace(
        gateway,
        request.workspace_key,
    )

    try:
        service = SupplierIngestionService(db)

        result = service.ingest(
            ctx=ctx,
            filename=request.filename,
            content=content,
        )

        response = SupplierIngestResponse(
            workspace_id=result.workspace_id,
            source_id=result.source_id,
            supplier_id=result.supplier_id,
            claim_version_ids=list(
                result.claim_version_ids
            ),
            newly_created_versions=(
                result.newly_created_versions
            ),
            source_trust_status="unverified",
            activated=False,
        )

        db.commit()
        return response

    except (SupplierDocumentError, ValueError, TypeError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except (WorkspaceNotFoundError, CrossWorkspaceError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=403,
            detail="Workspace or source access denied.",
        ) from exc

    except Exception:
        db.rollback()
        raise
