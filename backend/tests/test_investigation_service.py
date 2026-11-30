"""PostgreSQL investigation provenance and authorization checks."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import ClaimVersion, DependencyEdge, Source
from app.forensics.investigation import InvestigationError, InvestigationService
from app.memory.gateway import MemoryGateway
from app.memory.policy import TrustLevel
from app.memory.provenance import ProvenanceService
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    AuthorizationDeniedError,
)
from tests.test_provenance_graph import _record_decision_chain


@pytest.mark.integration
def test_case_traces_real_chain_and_rejects_other_workspace():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection, connection.begin() as transaction:
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            ctx, source, version, generation, retrieval, decision = (
                _record_decision_chain(db)
            )
            service = InvestigationService(db)
            actor = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            case = service.create(
                ctx, "source", source.id, "Review suspicious source", actor
            )
            result = service.investigate(ctx, case.id, "downstream")
            assert {n.node_id for n in result.nodes} >= {
                source.id,
                version.id,
                generation.id,
                retrieval.retrieval_event_id,
                decision.id,
            }
            assert (
                result.classifications[f"decision:{decision.id}"] == "POSSIBLE_IMPACT"
            )
            backward_case = service.create(
                ctx, "decision", decision.id, "Trace decision", actor
            )
            backward = service.investigate(ctx, backward_case.id, "upstream")
            assert {n.node_id for n in backward.nodes} >= {
                source.id,
                version.id,
                retrieval.retrieval_event_id,
                decision.id,
            }
            bounded = service.investigate(ctx, case.id, "downstream", max_results=1)
            assert bounded.truncated
            assert (
                service.evaluate_retrieval(ctx, case.id, retrieval.retrieval_event_id)[
                    "classification"
                ]
                == "CONFIRMED_RECORDED_DEPENDENCY"
            )
            empty = MemoryGateway(db).retrieve_with_provenance(
                ctx, "empty-run", "No matching subject", subject_key="absent"
            )
            assert (
                service.evaluate_retrieval(ctx, case.id, empty.retrieval_event_id)[
                    "classification"
                ]
                == "UNAFFECTED"
            )
            assert any(
                item["generation_id"] == generation.id
                and version.id in item["validated_membership_version_ids"]
                for item in result.retrieval_generations
            )
            assert (
                result.evidence_metadata[f"source:{source.id}"]["sha256"]
                == source.sha256
            )
            assert (
                result.evidence_metadata[f"source:{source.id}"][
                    "trust_status_as_of_retrieval"
                ]
                is None
            )
            assert (
                case.reason == "Review suspicious source"
                and case.actor_id == "reviewer"
            )
            other = MemoryGateway(db).get_or_create_workspace(f"other-{uuid4()}")
            with pytest.raises(InvestigationError):
                service.get(other, case.id)
            with pytest.raises(InvestigationError):
                service.evaluate_retrieval(other, case.id, retrieval.retrieval_event_id)
            with pytest.raises(InvestigationError):
                service.create(ctx, "artifact", "missing", "reason", actor)
            with pytest.raises(InvestigationError):
                service.create(ctx, "source", source.id, "  ", actor)
            with pytest.raises(AuthorizationDeniedError):
                service.create(
                    ctx,
                    "source",
                    source.id,
                    "reason",
                    AuthorizationContext("agent", ActorRole.AGENT, ctx.workspace_id),
                )
            # A same-workspace edge with valid-looking endpoints is still not
            # evidence if the version points to a different source.
            unrelated = Source(
                workspace_id=ctx.workspace_id,
                filename="other.txt",
                source_type="document",
                sha256=uuid4().hex * 2,
                trust_status="unverified",
            )
            db.add(unrelated)
            db.flush()
            db.add(
                DependencyEdge(
                    workspace_id=ctx.workspace_id,
                    parent_type="source",
                    parent_id=unrelated.id,
                    child_type="claim_version",
                    child_id=version.id,
                    relationship_type="extracted_from",
                )
            )
            db.flush()
            forged_case = service.create(
                ctx, "source", unrelated.id, "Check forged edge", actor
            )
            forged = service.investigate(ctx, forged_case.id, "downstream")
            assert forged.evidence_issues
            assert (
                forged.classifications[f"claim_version:{version.id}"]
                == "UNKNOWN_INSUFFICIENT_EVIDENCE"
            )
            db.add(
                DependencyEdge(
                    workspace_id=ctx.workspace_id,
                    parent_type="claim_version",
                    parent_id=version.id,
                    child_type="source",
                    child_id=source.id,
                    relationship_type="legacy_cycle",
                )
            )
            db.flush()
            cycle = ProvenanceService(db).traverse(
                ctx.workspace_id,
                "source",
                source.id,
                direction="downstream",
                max_depth=3,
                max_results=10,
            )
            assert len(cycle.edges) <= 10
            assert len({(node.node_type, node.node_id) for node in cycle.nodes}) == len(
                cycle.nodes
            )
            legacy = ClaimVersion(
                claim_id=version.claim_id,
                version_number=2,
                value="legacy",
                source_id=source.id,
                trust_status="unverified",
                visibility_status="eligible",
            )
            db.add(legacy)
            db.flush()
            legacy_case = service.create(
                ctx, "claim_version", legacy.id, "Legacy evidence", actor
            )
            legacy_result = service.investigate(ctx, legacy_case.id, "upstream")
            assert legacy_result.evidence_issues
        transaction.rollback()
    engine.dispose()


@pytest.mark.integration
def test_case_and_graph_survive_independent_engines():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    first = create_engine(url)
    with Session(first, expire_on_commit=False) as db:
        ctx, source, _version, _generation, _retrieval, decision = (
            _record_decision_chain(db)
        )
        case = InvestigationService(db).create(
            ctx,
            "source",
            source.id,
            "Persistence test",
            AuthorizationContext("reviewer", ActorRole.REVIEWER, ctx.workspace_id),
        )
        key, case_id, decision_id = ctx.workspace_key, case.id, decision.id
        db.commit()
    first.dispose()
    second = create_engine(url)
    with Session(second) as db:
        ctx = MemoryGateway(db).resolve_workspace(key)
        service = InvestigationService(db)
        assert service.get(ctx, case_id).reason == "Persistence test"
        result = service.investigate(ctx, case_id, "downstream")
        assert result.classifications[f"decision:{decision_id}"] == "POSSIBLE_IMPACT"
    second.dispose()


@pytest.mark.integration
def test_wide_graph_historical_generation_and_rollback():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            ctx, source, original, generation, _retrieval, decision = (
                _record_decision_chain(db)
            )
            gateway = MemoryGateway(db)
            actor = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            service = InvestigationService(db)
            versions = [
                gateway.append_claim_version(
                    ctx, "supplier.acme", f"field-{i}", str(i), source.id
                )
                for i in range(12)
            ]
            candidate = gateway.create_candidate_generation(
                ctx, [original.id, *[v.id for v in versions]]
            )
            assert candidate.id != generation.id
            gateway.activate_generation(ctx, candidate.id, TrustLevel.VERIFIED)
            shared_retrieval = gateway.retrieve_with_provenance(
                ctx, "shared-run", "all fields"
            )
            shared_decision = gateway.record_agent_decision(
                ctx,
                "shared-run",
                shared_retrieval.retrieval_event_id,
                "Recorded answer",
            )
            assert generation.state == "retired"
            case = service.create(
                ctx, "decision", decision.id, "Historical trace", actor
            )
            result = service.investigate(ctx, case.id, "upstream")
            assert result.retrieval_generations[0]["generation_id"] == generation.id
            assert (
                original.id
                in result.retrieval_generations[0]["validated_membership_version_ids"]
            )
            source_case = service.create(ctx, "source", source.id, "Wide trace", actor)
            complete = service.investigate(
                ctx, source_case.id, "downstream", max_results=200
            )
            assert (
                sum(node.node_id == shared_decision.id for node in complete.nodes) == 1
            )
            assert (
                sum(
                    edge.child_id == shared_retrieval.retrieval_event_id
                    and edge.relationship_type == "retrieved_in"
                    for edge in complete.edges
                )
                == 13
            )
            limited = service.investigate(
                ctx, source_case.id, "downstream", max_results=4
            )
            assert limited.truncated and len(limited.edges) == 4
            repeated = service.investigate(
                ctx, source_case.id, "downstream", max_results=4
            )
            assert [e.id for e in limited.edges] == [e.id for e in repeated.edges]
            temporary_id = None
            with pytest.raises(RuntimeError), db.begin_nested():
                temporary = service.create(
                    ctx, "source", source.id, "Rollback case", actor
                )
                temporary_id = temporary.id
                raise RuntimeError("rollback")
            with pytest.raises(InvestigationError):
                service.get(ctx, temporary_id)
        transaction.rollback()
    engine.dispose()
