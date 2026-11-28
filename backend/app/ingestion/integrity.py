"""Source integrity and provenance verification for supplier documents.

Verification is read-only. A matching hash proves that supplied bytes
match the registered digest, not that the source is truthful or trusted.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    Claim,
    ClaimVersion,
    MemoryWorkspace,
    Source,
)
from app.ingestion.supplier_parser import parse_supplier_document
from app.memory.gateway import (
    CrossWorkspaceError,
    WorkspaceContext,
    WorkspaceNotFoundError,
)


@dataclass(frozen=True)
class SourceIntegrityReport:
    workspace_id: str
    source_id: str
    expected_sha256: str
    computed_sha256: str
    content_matches: bool
    claims_match: bool
    matched_version_ids: tuple[str, ...]
    missing_or_mismatched_fields: tuple[str, ...]

    @property
    def verified(self) -> bool:
        """Integrity verdict, not a source trust assessment."""
        return self.content_matches and self.claims_match


class SourceIntegrityVerifier:
    """Compare supplied document bytes with recorded evidence."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def verify(
        self,
        ctx: WorkspaceContext,
        source_id: str,
        content: bytes,
    ) -> SourceIntegrityReport:
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("A source ID is required.")

        if not isinstance(content, bytes):
            raise TypeError("Document content must be bytes.")

        # Validate both parts of the resolved workspace identity.
        workspace = self._session.scalar(
            select(MemoryWorkspace).where(MemoryWorkspace.id == ctx.workspace_id)
        )

        if workspace is None or workspace.workspace_key != ctx.workspace_key:
            raise WorkspaceNotFoundError("Invalid workspace context.")

        source = self._session.scalar(
            select(Source).where(
                Source.id == source_id,
                Source.workspace_id == workspace.id,
            )
        )

        if source is None:
            raise CrossWorkspaceError("Source unavailable in this workspace.")

        if source.source_type != "document":
            raise ValueError("Source is not a document.")

        computed = sha256(content).hexdigest()
        content_matches = computed == source.sha256

        # Do not interpret altered bytes as the registered document.
        if not content_matches:
            return SourceIntegrityReport(
                workspace_id=workspace.id,
                source_id=source.id,
                expected_sha256=source.sha256,
                computed_sha256=computed,
                content_matches=False,
                claims_match=False,
                matched_version_ids=(),
                missing_or_mismatched_fields=(),
            )

        parsed = parse_supplier_document(content)

        versions = self._session.scalars(
            select(ClaimVersion)
            .join(
                Claim,
                Claim.id == ClaimVersion.claim_id,
            )
            .where(
                Claim.workspace_id == workspace.id,
                Claim.subject_key == parsed.supplier_id,
                ClaimVersion.source_id == source.id,
            )
            .order_by(
                ClaimVersion.version_number,
                ClaimVersion.id,
            )
        ).all()

        # Index evidence by the actual claim field and recorded value.
        evidence: dict[tuple[str, str], ClaimVersion] = {}

        for version in versions:
            claim = self._session.get(Claim, version.claim_id)

            if claim is None:
                continue

            key = (claim.field_key, version.value)
            evidence.setdefault(key, version)

        matched = []
        mismatched = []

        for field_key, value in parsed.claim_fields().items():
            version = evidence.get((field_key, value))

            if version is None:
                mismatched.append(field_key)
            else:
                matched.append(version.id)

        return SourceIntegrityReport(
            workspace_id=workspace.id,
            source_id=source.id,
            expected_sha256=source.sha256,
            computed_sha256=computed,
            content_matches=True,
            claims_match=not mismatched,
            matched_version_ids=tuple(matched),
            missing_or_mismatched_fields=tuple(mismatched),
        )
