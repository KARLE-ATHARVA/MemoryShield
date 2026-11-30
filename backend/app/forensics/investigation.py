"""Phase D case creation and deterministic graph investigation."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    AgentDecision,
    Claim,
    ClaimVersion,
    GenerationClaimVersion,
    Incident,
    RetrievalEvent,
    Source,
)
from app.memory.gateway import WorkspaceContext
from app.memory.provenance import ProvenanceError, ProvenanceService
from app.memory.security import ActorRole, AuthorizationContext, require_authorization


class InvestigationError(ValueError):
    pass


@dataclass(frozen=True)
class InvestigationResult:
    incident: Incident
    nodes: tuple[object, ...]
    edges: tuple[object, ...]
    truncated: bool
    classifications: dict[str, str]
    retrieval_generations: tuple[dict, ...] = ()
    direction: str = "downstream"
    evidence_metadata: dict | None = None
    evidence_issues: tuple[dict, ...] = ()


class InvestigationService:
    _types = frozenset(
        {"source", "claim_version", "generation", "retrieval", "decision"}
    )

    def __init__(self, session: Session):
        self.session = session
        self.graph = ProvenanceService(session)

    def _workspace(self, kind: str, identifier: str) -> str | None:
        return self.graph._workspace_for(kind, identifier)

    def create(
        self,
        ctx: WorkspaceContext,
        node_type: str,
        node_id: str,
        reason: str,
        actor: AuthorizationContext,
    ) -> Incident:
        require_authorization(
            actor, ctx.workspace_id, frozenset({ActorRole.REVIEWER, ActorRole.SYSTEM})
        )
        if node_type not in self._types:
            raise InvestigationError("Unsupported suspicious node type.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 4096:
            raise InvestigationError("A non-empty investigation reason is required.")
        if self._workspace(node_type, node_id) != ctx.workspace_id:
            raise InvestigationError(
                "Suspicious node is unavailable in this workspace."
            )
        incident = Incident(
            workspace_id=ctx.workspace_id,
            suspect_node_type=node_type,
            suspect_node_id=node_id,
            reason=reason.strip(),
            actor_id=actor.actor_id,
            status="investigating",
        )
        self.session.add(incident)
        self.session.flush()
        return incident

    def investigate(
        self,
        ctx: WorkspaceContext,
        incident_id: str,
        direction: str,
        max_depth: int = 8,
        max_results: int = 200,
    ) -> InvestigationResult:
        incident = self.get(ctx, incident_id)
        try:
            trace = self.graph.traverse(
                ctx.workspace_id,
                incident.suspect_node_type,
                incident.suspect_node_id,
                direction=direction,
                max_depth=max_depth,
                max_results=max_results,
            )
        except ProvenanceError as exc:
            raise InvestigationError(str(exc)) from exc
        # A polymorphic edge is a recorded assertion, not a foreign key. Check
        # its corresponding persisted relationship before reporting it as fact.
        issues = []
        invalid_edges = set()
        for edge in trace.edges:
            if (
                self._workspace(edge.parent_type, edge.parent_id) != ctx.workspace_id
                or self._workspace(edge.child_type, edge.child_id) != ctx.workspace_id
            ):
                raise InvestigationError(
                    "Provenance contains an invalid workspace relationship."
                )
            if edge.relationship_type == "extracted_from":
                version = self.session.get(ClaimVersion, edge.child_id)
                valid = version is not None and version.source_id == edge.parent_id
            elif edge.relationship_type == "included_in":
                valid = (
                    self.session.scalar(
                        select(GenerationClaimVersion.version_id).where(
                            GenerationClaimVersion.workspace_id == ctx.workspace_id,
                            GenerationClaimVersion.version_id == edge.parent_id,
                            GenerationClaimVersion.generation_id == edge.child_id,
                        )
                    )
                    is not None
                )
            elif edge.relationship_type == "retrieved_in":
                retrieval = self.session.get(RetrievalEvent, edge.child_id)
                valid = retrieval is not None and edge.parent_id in (
                    retrieval.retrieved_version_ids or []
                )
                if valid and retrieval.generation_id is not None:
                    valid = (
                        self.session.scalar(
                            select(GenerationClaimVersion.version_id).where(
                                GenerationClaimVersion.workspace_id == ctx.workspace_id,
                                GenerationClaimVersion.generation_id
                                == retrieval.generation_id,
                                GenerationClaimVersion.version_id == edge.parent_id,
                            )
                        )
                        is not None
                    )
            elif edge.relationship_type == "informed_decision":
                decision = self.session.get(AgentDecision, edge.child_id)
                valid = (
                    decision is not None
                    and decision.retrieval_event_id == edge.parent_id
                )
            else:
                valid = False
            if not valid:
                invalid_edges.add(edge.id)
                issues.append(
                    {
                        "edge_id": edge.id,
                        "classification": "UNKNOWN_INSUFFICIENT_EVIDENCE",
                        "explanation": "Recorded edge does not match its underlying relationship.",
                    }
                )
        # Only nodes reachable through fully validated edges can be treated as
        # recorded dependencies. Invalid edges never establish a causal path.
        reachable = {(incident.suspect_node_type, incident.suspect_node_id)}
        changed = True
        while changed:
            changed = False
            for edge in trace.edges:
                if edge.id in invalid_edges:
                    continue
                parent = (edge.parent_type, edge.parent_id)
                child = (edge.child_type, edge.child_id)
                start, end = (
                    (parent, child) if direction == "downstream" else (child, parent)
                )
                if start in reachable and end not in reachable:
                    reachable.add(end)
                    changed = True
        classifications = {}
        for node in trace.nodes:
            key = f"{node.node_type}:{node.node_id}"
            classifications[key] = (
                "UNKNOWN_INSUFFICIENT_EVIDENCE"
                if (node.node_type, node.node_id) not in reachable
                or node.node_id == incident.suspect_node_id
                and node.node_type == incident.suspect_node_type
                else "POSSIBLE_IMPACT"
                if node.node_type == "decision" and direction == "downstream"
                else "CONFIRMED_RECORDED_DEPENDENCY"
            )
        if direction == "upstream" and not trace.truncated:
            observed = {
                (edge.parent_type, edge.parent_id, edge.child_type, edge.child_id)
                for edge in trace.edges
                if edge.id not in invalid_edges
            }
            for node in trace.nodes:
                expected = []
                if node.node_type == "claim_version":
                    version = self.session.get(ClaimVersion, node.node_id)
                    if version is not None:
                        expected.append(
                            ("source", version.source_id, "claim_version", version.id)
                        )
                elif node.node_type == "decision":
                    decision = self.session.get(AgentDecision, node.node_id)
                    if decision is not None and decision.retrieval_event_id:
                        expected.append(
                            (
                                "retrieval",
                                decision.retrieval_event_id,
                                "decision",
                                decision.id,
                            )
                        )
                elif node.node_type == "retrieval":
                    retrieval = self.session.get(RetrievalEvent, node.node_id)
                    if retrieval is not None and isinstance(
                        retrieval.retrieved_version_ids, list
                    ):
                        expected.extend(
                            ("claim_version", vid, "retrieval", retrieval.id)
                            for vid in retrieval.retrieved_version_ids
                            if isinstance(vid, str)
                        )
                for relationship in expected:
                    if relationship not in observed:
                        issues.append(
                            {
                                "edge_id": None,
                                "classification": "UNKNOWN_INSUFFICIENT_EVIDENCE",
                                "explanation": "A relationally referenced provenance edge is missing from the graph.",
                            }
                        )
        generation_context = []
        source_ids = [n.node_id for n in trace.nodes if n.node_type == "source"]
        version_ids = [n.node_id for n in trace.nodes if n.node_type == "claim_version"]
        metadata = {}
        for source in self.session.scalars(
            select(Source).where(
                Source.workspace_id == ctx.workspace_id, Source.id.in_(source_ids)
            )
        ):
            metadata[f"source:{source.id}"] = {
                "sha256": source.sha256,
                "current_trust_status": source.trust_status,
                "trust_status_as_of_retrieval": None,
            }
        for version in self.session.scalars(
            select(ClaimVersion)
            .join(Claim, Claim.id == ClaimVersion.claim_id)
            .where(
                Claim.workspace_id == ctx.workspace_id, ClaimVersion.id.in_(version_ids)
            )
        ):
            metadata[f"claim_version:{version.id}"] = {
                "source_id": version.source_id,
                "version_number": version.version_number,
                "recorded_trust_status": version.trust_status,
                "current_visibility_status": version.visibility_status,
            }
        for node in trace.nodes:
            if node.node_type != "retrieval":
                continue
            retrieval = self.session.get(RetrievalEvent, node.node_id)
            if retrieval is not None:
                memberships = []
                if retrieval.generation_id is not None:
                    memberships = list(
                        self.session.scalars(
                            select(GenerationClaimVersion.version_id)
                            .where(
                                GenerationClaimVersion.workspace_id == ctx.workspace_id,
                                GenerationClaimVersion.generation_id
                                == retrieval.generation_id,
                                GenerationClaimVersion.version_id.in_(
                                    retrieval.retrieved_version_ids or []
                                ),
                            )
                            .order_by(GenerationClaimVersion.version_id)
                        ).all()
                    )
                generation_context.append(
                    {
                        "retrieval_id": retrieval.id,
                        "generation_id": retrieval.generation_id,
                        "retrieved_version_ids": list(
                            retrieval.retrieved_version_ids or []
                        ),
                        "relationship": "retrieval_generation_foreign_key",
                        "validated_membership_version_ids": memberships,
                    }
                )
        return InvestigationResult(
            incident,
            trace.nodes,
            trace.edges,
            trace.truncated,
            classifications,
            tuple(generation_context),
            direction,
            metadata,
            tuple(issues),
        )

    def evaluate_retrieval(
        self, ctx: WorkspaceContext, incident_id: str, retrieval_id: str
    ) -> dict:
        """Evaluate exact exposure for a source/version against one retrieval.

        This conclusion concerns recorded retrieval membership only; it is not
        a conclusion about any other pathway or causal influence.
        """
        incident = self.get(ctx, incident_id)
        retrieval = self.session.get(RetrievalEvent, retrieval_id)
        if retrieval is None or retrieval.workspace_id != ctx.workspace_id:
            raise InvestigationError("Retrieval is unavailable in this workspace.")
        if incident.suspect_node_type == "claim_version":
            suspect_ids = {incident.suspect_node_id}
        elif incident.suspect_node_type == "source":
            suspect_ids = set(
                self.session.scalars(
                    select(ClaimVersion.id)
                    .join(Claim, Claim.id == ClaimVersion.claim_id)
                    .where(
                        ClaimVersion.source_id == incident.suspect_node_id,
                        Claim.workspace_id == ctx.workspace_id,
                    )
                ).all()
            )
        else:
            return {
                "retrieval_id": retrieval.id,
                "classification": "UNKNOWN_INSUFFICIENT_EVIDENCE",
                "explanation": "Exposure evaluation requires a source or claim version.",
            }
        recorded_ids = retrieval.retrieved_version_ids
        if (
            (
                not suspect_ids
                or not isinstance(recorded_ids, list)
                or any(not isinstance(value, str) for value in recorded_ids)
            )
            or retrieval.generation_id is None
            and recorded_ids
            or retrieval.generation_id is not None
            and set(recorded_ids)
            != set(
                self.session.scalars(
                    select(GenerationClaimVersion.version_id).where(
                        GenerationClaimVersion.workspace_id == ctx.workspace_id,
                        GenerationClaimVersion.generation_id == retrieval.generation_id,
                        GenerationClaimVersion.version_id.in_(recorded_ids),
                    )
                ).all()
            )
        ):
            classification = "UNKNOWN_INSUFFICIENT_EVIDENCE"
        elif suspect_ids.intersection(recorded_ids):
            classification = "CONFIRMED_RECORDED_DEPENDENCY"
        else:
            classification = "UNAFFECTED"
        return {
            "retrieval_id": retrieval.id,
            "classification": classification,
            "explanation": "Classification is limited to exact version IDs recorded in this retrieval; it does not establish causation or exclude other exposure pathways.",
        }

    def get(self, ctx: WorkspaceContext, incident_id: str) -> Incident:
        incident = self.session.scalar(
            select(Incident).where(
                Incident.id == incident_id, Incident.workspace_id == ctx.workspace_id
            )
        )
        if incident is None:
            raise InvestigationError("Investigation is unavailable in this workspace.")
        return incident
