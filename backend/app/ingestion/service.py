"""Controlled supplier-document ingestion into persistent memory.

Parsing is deterministic. All evidence writes go through the
Memory Gateway. Ingestion never promotes source trust, creates
an active generation, or commits the caller's transaction.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    Claim,
    ClaimVersion,
    MemoryWorkspace,
)
from app.ingestion.supplier_parser import (
    ParsedSupplierDocument,
    parse_supplier_document,
)
from app.memory.gateway import (
    MemoryGateway,
    WorkspaceContext,
    WorkspaceNotFoundError,
)


@dataclass(frozen=True)
class SupplierIngestionResult:
    """Evidence identifiers produced by one ingestion operation."""

    workspace_id: str
    source_id: str
    supplier_id: str
    claim_version_ids: tuple[str, ...]
    newly_created_versions: int


class SupplierIngestionService:
    """Persist parsed supplier facts through the controlled gateway."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._gateway = MemoryGateway(session)

    def ingest(
        self,
        ctx: WorkspaceContext,
        filename: str,
        content: bytes,
    ) -> SupplierIngestionResult:
        """Ingest one synthetic supplier document.

        Identical content in the same workspace reuses its source
        and previously created matching claim versions.

        The caller must commit or roll back the transaction.
        """
        parsed: ParsedSupplierDocument = parse_supplier_document(content)

        # Serialize ingestion per workspace. This coordinates
        # source deduplication and claim-version checks.
        workspace = self._session.scalar(
            select(MemoryWorkspace)
            .where(MemoryWorkspace.id == ctx.workspace_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if workspace is None or workspace.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        source = self._gateway.register_source(
            ctx=ctx,
            filename=filename,
            source_type="document",
            content=content,
        )

        version_ids: list[str] = []
        created = 0

        for field_key, value in parsed.claim_fields().items():
            existing = self._session.scalar(
                select(ClaimVersion)
                .join(
                    Claim,
                    Claim.id == ClaimVersion.claim_id,
                )
                .where(
                    Claim.workspace_id == workspace.id,
                    Claim.subject_key == parsed.supplier_id,
                    Claim.field_key == field_key,
                    ClaimVersion.source_id == source.id,
                    ClaimVersion.value == value,
                )
                .order_by(ClaimVersion.version_number.desc())
                .limit(1)
            )

            if existing is not None:
                version_ids.append(existing.id)
                continue

            version = self._gateway.append_claim_version(
                ctx=ctx,
                subject_key=parsed.supplier_id,
                field_key=field_key,
                value=value,
                source_id=source.id,
            )

            version_ids.append(version.id)
            created += 1

        return SupplierIngestionResult(
            workspace_id=workspace.id,
            source_id=source.id,
            supplier_id=parsed.supplier_id,
            claim_version_ids=tuple(version_ids),
            newly_created_versions=created,
        )
