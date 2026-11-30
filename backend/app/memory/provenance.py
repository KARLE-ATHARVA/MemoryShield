"""Validated, bounded provenance graph operations.

DependencyEdge is deliberately polymorphic, so database foreign keys cannot
express every endpoint relationship.  This service resolves each endpoint
against the real ORM record before writing an edge and scopes every new edge
to a workspace.  It is an internal write boundary; there is no public API for
clients to forge graph records.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.models import (
    AgentDecision,
    Claim,
    ClaimVersion,
    DependencyEdge,
    GenerationClaimVersion,
    MemoryGeneration,
    RetrievalEvent,
    Source,
)


class ProvenanceError(ValueError):
    """Raised when a requested provenance relationship is not genuine."""


NODE_TYPES = frozenset(
    {"source", "claim_version", "artifact", "generation", "retrieval", "decision"}
)
EDGE_TYPES = frozenset(
    {
        "extracted_from",
        "included_in",
        "derived_from",
        "retrieved_in",
        "informed_decision",
    }
)
ALLOWED_ENDPOINTS = {
    ("source", "claim_version", "extracted_from"),
    ("claim_version", "generation", "included_in"),
    ("claim_version", "retrieval", "retrieved_in"),
    ("retrieval", "decision", "informed_decision"),
}


@dataclass(frozen=True)
class ProvenanceNode:
    node_type: str
    node_id: str


@dataclass(frozen=True)
class ProvenanceTrace:
    nodes: tuple[ProvenanceNode, ...]
    edges: tuple[DependencyEdge, ...]
    generation_id: str | None = None
    generation_membership_version_ids: tuple[str, ...] = ()
    truncated: bool = False


class ProvenanceService:
    def __init__(self, session: Session) -> None:
        self._session = session

    def _workspace_for(self, node_type: str, node_id: str) -> str | None:
        if node_type == "source":
            record = self._session.get(Source, node_id)
            return record.workspace_id if record else None
        if node_type == "claim_version":
            return self._session.scalar(
                select(Claim.workspace_id)
                .join(ClaimVersion, ClaimVersion.claim_id == Claim.id)
                .where(ClaimVersion.id == node_id)
            )
        if node_type == "generation":
            record = self._session.get(MemoryGeneration, node_id)
            return record.workspace_id if record else None
        if node_type == "retrieval":
            record = self._session.get(RetrievalEvent, node_id)
            return record.workspace_id if record else None
        if node_type == "decision":
            return self._session.scalar(
                select(RetrievalEvent.workspace_id)
                .join(
                    AgentDecision, AgentDecision.retrieval_event_id == RetrievalEvent.id
                )
                .where(AgentDecision.id == node_id)
            )
        if node_type == "artifact":
            # Artifacts created before Phase C have no workspace ownership and
            # are intentionally not admitted to scoped graph operations.
            return None
        raise ProvenanceError("Unsupported provenance node type.")

    def record_edge(
        self,
        workspace_id: str,
        parent_type: str,
        parent_id: str,
        child_type: str,
        child_id: str,
        relationship_type: str,
    ) -> DependencyEdge:
        if parent_type not in NODE_TYPES or child_type not in NODE_TYPES:
            raise ProvenanceError("Unsupported provenance node type.")
        if relationship_type not in EDGE_TYPES:
            raise ProvenanceError("Unsupported provenance relationship type.")
        if (parent_type, child_type, relationship_type) not in ALLOWED_ENDPOINTS:
            raise ProvenanceError("Invalid provenance relationship endpoints.")
        if parent_type == child_type and parent_id == child_id:
            raise ProvenanceError("A provenance node cannot depend on itself.")
        if self._workspace_for(parent_type, parent_id) != workspace_id:
            raise ProvenanceError(
                "Parent provenance record is unavailable in workspace."
            )
        if self._workspace_for(child_type, child_id) != workspace_id:
            raise ProvenanceError(
                "Child provenance record is unavailable in workspace."
            )

        edge = self._session.scalar(
            select(DependencyEdge).where(
                DependencyEdge.workspace_id == workspace_id,
                DependencyEdge.parent_type == parent_type,
                DependencyEdge.parent_id == parent_id,
                DependencyEdge.child_type == child_type,
                DependencyEdge.child_id == child_id,
                DependencyEdge.relationship_type == relationship_type,
            )
        )
        if edge is not None:
            return edge
        edge = DependencyEdge(
            workspace_id=workspace_id,
            parent_type=parent_type,
            parent_id=parent_id,
            child_type=child_type,
            child_id=child_id,
            relationship_type=relationship_type,
        )
        self._session.add(edge)
        try:
            self._session.flush()
        except IntegrityError:
            # A concurrent transaction may have inserted exactly this edge.
            self._session.rollback()
            raise
        return edge

    def traverse(
        self,
        workspace_id: str,
        node_type: str,
        node_id: str,
        *,
        direction: str,
        max_depth: int = 8,
        max_results: int = 200,
    ) -> ProvenanceTrace:
        if direction not in {"upstream", "downstream"}:
            raise ValueError("direction must be upstream or downstream")
        if not 0 <= max_depth <= 32 or not 1 <= max_results <= 1000:
            raise ValueError("Invalid provenance traversal bounds.")
        if self._workspace_for(node_type, node_id) != workspace_id:
            raise ProvenanceError("Provenance node is unavailable in workspace.")

        visited = {(node_type, node_id)}
        frontier = [(node_type, node_id)]
        nodes = [ProvenanceNode(node_type, node_id)]
        edges: list[DependencyEdge] = []
        truncated = False
        for _ in range(max_depth):
            if not frontier or len(edges) >= max_results:
                break
            next_frontier: list[tuple[str, str]] = []
            for kind, identifier in frontier:
                if len(edges) >= max_results:
                    # Remaining frontier nodes were not examined.
                    truncated = True
                    break
                if direction == "upstream":
                    stmt = select(DependencyEdge).where(
                        DependencyEdge.workspace_id == workspace_id,
                        DependencyEdge.child_type == kind,
                        DependencyEdge.child_id == identifier,
                    )
                else:
                    stmt = select(DependencyEdge).where(
                        DependencyEdge.workspace_id == workspace_id,
                        DependencyEdge.parent_type == kind,
                        DependencyEdge.parent_id == identifier,
                    )
                for edge in self._session.scalars(
                    stmt.order_by(DependencyEdge.id).limit(max_results - len(edges) + 1)
                ).all():
                    if len(edges) >= max_results:
                        truncated = True
                        break
                    edges.append(edge)
                    other = (
                        (edge.parent_type, edge.parent_id)
                        if direction == "upstream"
                        else (edge.child_type, edge.child_id)
                    )
                    if other not in visited:
                        visited.add(other)
                        nodes.append(ProvenanceNode(*other))
                        next_frontier.append(other)
                if truncated:
                    break
            frontier = next_frontier
        # Check whether a depth boundary hides any adjacent edge, including
        # max_depth=0. This avoids reporting incomplete results as complete.
        if frontier and not truncated:
            for kind, identifier in frontier:
                side_type = (
                    DependencyEdge.child_type
                    if direction == "upstream"
                    else DependencyEdge.parent_type
                )
                side_id = (
                    DependencyEdge.child_id
                    if direction == "upstream"
                    else DependencyEdge.parent_id
                )
                if (
                    self._session.scalar(
                        select(DependencyEdge.id)
                        .where(
                            DependencyEdge.workspace_id == workspace_id,
                            side_type == kind,
                            side_id == identifier,
                        )
                        .limit(1)
                    )
                    is not None
                ):
                    truncated = True
                    break
        return ProvenanceTrace(tuple(nodes), tuple(edges), truncated=truncated)

    def trace_decision(self, workspace_id: str, decision_id: str) -> ProvenanceTrace:
        """Return actual exposure evidence leading to a recorded decision.

        The result intentionally describes exposure only: a retrieved claim is
        not asserted to have caused the model output unless a later behavioral
        verification records that separately.
        """
        trace = self.traverse(
            workspace_id,
            "decision",
            decision_id,
            direction="upstream",
        )
        decision = self._session.get(AgentDecision, decision_id)
        if decision is None or decision.retrieval_event_id is None:
            return trace
        retrieval = self._session.get(RetrievalEvent, decision.retrieval_event_id)
        if retrieval is None or retrieval.generation_id is None:
            return trace
        memberships = self._session.scalars(
            select(GenerationClaimVersion.version_id).where(
                GenerationClaimVersion.generation_id == retrieval.generation_id,
                GenerationClaimVersion.workspace_id == workspace_id,
            )
        ).all()
        return ProvenanceTrace(
            nodes=trace.nodes
            + (ProvenanceNode("generation", retrieval.generation_id),),
            edges=trace.edges,
            generation_id=retrieval.generation_id,
            generation_membership_version_ids=tuple(memberships),
            truncated=trace.truncated,
        )
