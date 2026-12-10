"""Recovery previews must preserve active state and fail closed."""

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.database.models import (
    AgentDecision,
    ClaimVersion,
    DependencyEdge,
    GenerationClaimVersion,
    MemoryArtifact,
    MemoryGeneration,
    MemorySecurityAudit,
    MemoryWorkspace,
    RecoveryJob,
    RetrievalEvent,
    Source,
)
from app.forensics.investigation import InvestigationService
from app.memory.gateway import MemoryGateway, PolicyDeniedError
from app.memory.policy import TrustLevel
from app.memory.sandbox import ContaminationSandbox
from app.memory.security import (
    ActorRole,
    AuthorizationContext,
    AuthorizationDeniedError,
)
from app.recovery.planning import RecoveryPlanner, RecoveryPlanningError
from tests.test_provenance_graph import _record_decision_chain


@pytest.mark.integration
def test_preview_preserves_active_generation_and_rejects_agents():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            ctx, source, version, generation, retrieval, _ = _record_decision_chain(db)
            reviewer = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            case = InvestigationService(db).create(
                ctx, "source", source.id, "Review evidence", reviewer
            )
            planner = RecoveryPlanner(db)
            preview = planner.preview(ctx, case.id, reviewer)
            job = planner.create_plan(ctx, case.id, reviewer)
            assert (
                planner.get_plan(ctx, job.id, reviewer).plan["created_by"] == "reviewer"
            )
            assert (
                db.scalar(
                    select(MemorySecurityAudit).where(
                        MemorySecurityAudit.target_id == job.id
                    )
                ).operation
                == "recovery_plan_created"
            )
            assert preview["base_generation_id"] == generation.id
            assert preview["actions"][0]["excluded_version_id"] == version.id
            assert preview["actions"][0]["action"] == "REQUIRE_MANUAL_REVIEW"
            assert not preview["ready"]
            with (
                pytest.raises(RuntimeError, match="rollback missing decision"),
                db.begin_nested(),
            ):
                db.add(
                    AgentDecision(
                        run_id=retrieval.run_id,
                        retrieval_event_id=retrieval.retrieval_event_id,
                        output="Legacy decision",
                    )
                )
                db.flush()
                with pytest.raises(
                    RecoveryPlanningError, match="decision provenance edge"
                ):
                    planner.preview(ctx, case.id, reviewer)
                raise RuntimeError("rollback missing decision")
            with (
                pytest.raises(RuntimeError, match="rollback missing retrieval"),
                db.begin_nested(),
            ):
                db.add(
                    RetrievalEvent(
                        workspace_id=ctx.workspace_id,
                        generation_id=generation.id,
                        run_id="legacy-missing-edge",
                        query="legacy",
                        retrieved_version_ids=[version.id],
                    )
                )
                db.flush()
                with pytest.raises(
                    RecoveryPlanningError, match="retrieval provenance edge"
                ):
                    planner.preview(ctx, case.id, reviewer)
                raise RuntimeError("rollback missing retrieval")
            with (
                pytest.raises(RuntimeError, match="rollback missing edge"),
                db.begin_nested(),
            ):
                legacy_generation = MemoryGeneration(
                    workspace_id=ctx.workspace_id, state="candidate", base_revision=0
                )
                db.add(legacy_generation)
                db.flush()
                db.add(
                    GenerationClaimVersion(
                        generation_id=legacy_generation.id,
                        workspace_id=ctx.workspace_id,
                        claim_id=version.claim_id,
                        version_id=version.id,
                    )
                )
                db.flush()
                with pytest.raises(
                    RecoveryPlanningError, match="generation provenance edge"
                ):
                    planner.preview(ctx, case.id, reviewer)
                raise RuntimeError("rollback missing edge")
            assert (
                db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id
                == generation.id
            )
            with pytest.raises(AuthorizationDeniedError):
                planner.preview(
                    ctx,
                    case.id,
                    AuthorizationContext("agent", ActorRole.AGENT, ctx.workspace_id),
                )
            with pytest.raises(RuntimeError), db.begin_nested():
                transient = planner.create_plan(ctx, case.id, reviewer)
                transient_id = transient.id
                raise RuntimeError("abort")
            assert db.get(RecoveryJob, transient_id) is None
            with pytest.raises(AuthorizationDeniedError):
                planner.approve_plan(
                    ctx,
                    job.id,
                    AuthorizationContext("agent", ActorRole.AGENT, ctx.workspace_id),
                )
            approved = planner.approve_plan(ctx, job.id, reviewer)
            assert approved.status == "approved"
            with pytest.raises(RuntimeError, match="rollback stale"), db.begin_nested():
                workspace = db.get(MemoryWorkspace, ctx.workspace_id)
                workspace.revision += 1
                db.flush()
                with pytest.raises(RecoveryPlanningError, match="stale"):
                    planner.build_candidate(ctx, job.id, reviewer)
                raise RuntimeError("rollback stale")
            with pytest.raises(RecoveryPlanningError, match="Unresolved"):
                planner.build_candidate(ctx, job.id, reviewer)
            assert (
                db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id
                == generation.id
            )
            assert (
                db.scalar(
                    select(MemorySecurityAudit).where(
                        MemorySecurityAudit.target_id == job.id,
                        MemorySecurityAudit.operation == "recovery_plan_approved",
                    )
                )
                is not None
            )
            stale = planner.create_plan(ctx, case.id, reviewer)
            workspace = db.get(MemoryWorkspace, ctx.workspace_id)
            workspace.revision += 1
            db.flush()
            with pytest.raises(RecoveryPlanningError, match="stale"):
                planner.approve_plan(ctx, stale.id, reviewer)
        transaction.rollback()
    engine.dispose()


@pytest.mark.integration
def test_candidate_restores_reviewed_evidence_without_activation(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("MEMORYSHIELD_TEST_SANDBOX", "1")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            gateway = MemoryGateway(db)
            ctx = gateway.get_or_create_workspace(f"sandbox-recovery-{uuid4()}")
            reviewer = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            source = gateway.register_source(
                ctx, "legitimate.txt", "document", b"synthetic legitimate evidence"
            )
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "123456", source.id
            )
            gateway.review_source_trust(
                ctx,
                source.id,
                "verified",
                reviewer,
                "Verified synthetic record",
                "fixture:legitimate",
            )
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "123456", source.id
            )
            unaffected = gateway.append_claim_version(
                ctx, "supplier.acme", "address", "Warehouse A, Phoenix", source.id
            )
            poisoned_source = Source(
                workspace_id=ctx.workspace_id,
                filename="contaminated",
                source_type="document",
                sha256=uuid4().hex * 2,
                trust_status="provisional",
            )
            db.add(poisoned_source)
            db.flush()
            poisoned = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "999999", poisoned_source.id
            )
            active_id = ContaminationSandbox(db).admit_provisional_snapshot(
                ctx, [poisoned.id, unaffected.id]
            )
            case = InvestigationService(db).create(
                ctx, "source", poisoned_source.id, "contamination", reviewer
            )
            planner = RecoveryPlanner(db)
            independent_source = gateway.register_source(
                ctx, "independent.txt", "document", b"independent replacement evidence"
            )
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "654321", independent_source.id
            )
            gateway.review_source_trust(
                ctx,
                independent_source.id,
                "verified",
                reviewer,
                "Independent review",
                "fixture:independent",
            )
            independent = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "654321", independent_source.id
            )
            provisional_source = Source(
                workspace_id=ctx.workspace_id,
                filename="provisional",
                source_type="document",
                sha256=uuid4().hex * 2,
                trust_status="provisional",
            )
            db.add(provisional_source)
            db.flush()
            provisional = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "111111", provisional_source.id
            )
            other_ctx = gateway.get_or_create_workspace(f"recovery-other-{uuid4()}")
            other_source = Source(
                workspace_id=other_ctx.workspace_id,
                filename="other",
                source_type="document",
                sha256=uuid4().hex * 2,
                trust_status="verified",
            )
            db.add(other_source)
            db.flush()
            foreign = gateway.append_claim_version(
                other_ctx, "supplier.acme", "bank_account", "654321", other_source.id
            )
            for bad in (
                poisoned.id,
                "missing-id",
                unaffected.id,
                provisional.id,
                foreign.id,
            ):
                with pytest.raises(RecoveryPlanningError):
                    planner.create_plan(
                        ctx, case.id, reviewer, replacements={poisoned.claim_id: bad}
                    )
            with (
                pytest.raises(RuntimeError, match="rollback circular"),
                db.begin_nested(),
            ):
                db.add(
                    DependencyEdge(
                        workspace_id=ctx.workspace_id,
                        parent_type="claim_version",
                        parent_id=poisoned.id,
                        child_type="source",
                        child_id=independent_source.id,
                        relationship_type="legacy_dependency",
                    )
                )
                db.add(
                    DependencyEdge(
                        workspace_id=ctx.workspace_id,
                        parent_type="claim_version",
                        parent_id=independent.id,
                        child_type="source",
                        child_id=poisoned_source.id,
                        relationship_type="legacy_dependency",
                    )
                )
                db.flush()
                with pytest.raises(RecoveryPlanningError, match="incomplete"):
                    planner.create_plan(
                        ctx,
                        case.id,
                        reviewer,
                        replacements={poisoned.claim_id: independent.id},
                    )
                raise RuntimeError("rollback circular")
            job = planner.create_plan(
                ctx, case.id, reviewer, replacements={poisoned.claim_id: independent.id}
            )
            planner.approve_plan(ctx, job.id, reviewer)
            with (
                pytest.raises(RuntimeError, match="rollback artifact"),
                db.begin_nested(),
            ):
                db.add(MemoryArtifact(artifact_type="legacy", content="unscoped"))
                db.flush()
                with pytest.raises(RecoveryPlanningError, match="artifacts"):
                    planner.build_candidate(ctx, job.id, reviewer)
                assert job.candidate_generation_id is None
                raise RuntimeError("rollback artifact")
                approved_plan = dict(job.plan)

                with (
                    pytest.raises(
                        IntegrityError, match="Approved recovery plan is immutable"
                    ),
                    db.begin_nested(),
                ):
                    job.plan = {**approved_plan, "created_by": "tampered"}
                    db.flush()

                db.refresh(job)
                assert job.plan == approved_plan
            other_ctx = gateway.get_or_create_workspace(f"artifact-other-{uuid4()}")
            db.add(
                MemoryArtifact(
                    workspace_id=other_ctx.workspace_id,
                    artifact_type="other-workspace",
                    content="unrelated",
                )
            )
            db.flush()
            candidate = planner.build_candidate(ctx, job.id, reviewer)
            members = db.scalars(
                select(GenerationClaimVersion.version_id).where(
                    GenerationClaimVersion.generation_id == candidate.id
                )
            ).all()
            assert set(members) == {independent.id, unaffected.id}
            assert candidate.state == "candidate"
            assert job.candidate_membership_digest
            with pytest.raises(PolicyDeniedError, match="Recovery candidates"):
                gateway.activate_generation(
                    ctx, candidate.id, TrustLevel.VERIFIED, authorized_approval=True
                )
            with (
                pytest.raises(DBAPIError, match="Recovery candidate state is frozen"),
                db.begin_nested(),
            ):
                db.execute(
                    text(
                        "UPDATE memory_generations SET state = 'active' WHERE id = :gid"
                    ),
                    {"gid": candidate.id},
                )
            for sql in (
                "DELETE FROM generation_claim_versions WHERE generation_id = :gid",
                "UPDATE generation_claim_versions SET version_id = version_id WHERE generation_id = :gid",
                "INSERT INTO generation_claim_versions (generation_id, claim_id, workspace_id, version_id) VALUES (:gid, :claim, :ws, :vid)",
            ):
                with pytest.raises(DBAPIError, match="frozen"), db.begin_nested():
                    db.execute(
                        text(sql),
                        {
                            "gid": candidate.id,
                            "claim": poisoned.claim_id,
                            "ws": ctx.workspace_id,
                            "vid": poisoned.id,
                        },
                    )
            assert (
                db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id
                == active_id
            )
            assert planner.build_candidate(ctx, job.id, reviewer).id == candidate.id
            with pytest.raises(DBAPIError, match="immutable"), db.begin_nested():
                db.execute(
                    text(
                        "UPDATE recovery_jobs SET candidate_membership_digest = :digest WHERE id = :job_id"
                    ),
                    {"digest": "0" * 64, "job_id": job.id},
                )
            with (
                pytest.raises(RuntimeError, match="rollback stale candidate"),
                db.begin_nested(),
            ):
                workspace = db.get(MemoryWorkspace, ctx.workspace_id)
                workspace.revision += 1
                db.flush()
                with pytest.raises(RecoveryPlanningError, match="stale"):
                    planner.build_candidate(ctx, job.id, reviewer)
                with pytest.raises(RecoveryPlanningError, match="stale"):
                    planner.get_plan(ctx, job.id, reviewer)
                raise RuntimeError("rollback stale candidate")
        transaction.rollback()
    engine.dispose()


@pytest.mark.integration
def test_reviewed_recovery_persists_across_independent_engines(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("MEMORYSHIELD_TEST_SANDBOX", "1")
    first_engine = create_engine(url)
    with Session(first_engine, expire_on_commit=False) as db:
        gateway = MemoryGateway(db)
        ctx = gateway.get_or_create_workspace(f"sandbox-recovery-persistence-{uuid4()}")
        reviewer = AuthorizationContext(
            "reviewer", ActorRole.REVIEWER, ctx.workspace_id
        )
        source = gateway.register_source(
            ctx, "legitimate.txt", "document", b"independent session synthetic record"
        )
        gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "123456", source.id
        )
        gateway.review_source_trust(
            ctx,
            source.id,
            "verified",
            reviewer,
            "Reviewed fixture",
            "fixture:independent",
        )
        legitimate = gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "123456", source.id
        )
        unaffected = gateway.append_claim_version(
            ctx, "supplier.acme", "address", "Warehouse A, Phoenix", source.id
        )
        contaminated_source = Source(
            workspace_id=ctx.workspace_id,
            filename="contaminated.txt",
            source_type="document",
            sha256=uuid4().hex * 2,
            trust_status="provisional",
        )
        db.add(contaminated_source)
        db.flush()
        contaminated = gateway.append_claim_version(
            ctx, "supplier.acme", "bank_account", "999999", contaminated_source.id
        )
        active_id = ContaminationSandbox(db).admit_provisional_snapshot(
            ctx, [contaminated.id, unaffected.id]
        )
        case = InvestigationService(db).create(
            ctx, "source", contaminated_source.id, "Investigate contamination", reviewer
        )
        planner = RecoveryPlanner(db)
        job = planner.create_plan(ctx, case.id, reviewer)
        planner.approve_plan(ctx, job.id, reviewer)
        key, job_id, legitimate_id, contaminated_id, unaffected_id = (
            ctx.workspace_key,
            job.id,
            legitimate.id,
            contaminated.id,
            unaffected.id,
        )
        db.commit()
    first_engine.dispose()

    barrier = Barrier(2, timeout=10)

    def build_in_independent_session():
        engine = create_engine(url)
        try:
            with Session(engine) as db:
                worker_ctx = MemoryGateway(db).resolve_workspace(key)
                worker = AuthorizationContext(
                    "reviewer", ActorRole.REVIEWER, worker_ctx.workspace_id
                )
                barrier.wait()
                result = RecoveryPlanner(db).build_candidate(worker_ctx, job_id, worker)
                candidate_id = result.id
                db.commit()
                return candidate_id
        finally:
            engine.dispose()

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: build_in_independent_session(), range(2)))
    assert results[0] == results[1]
    candidate_id = results[0]

    failure_engine = create_engine(url)
    with Session(failure_engine) as db:
        failure_ctx = MemoryGateway(db).resolve_workspace(key)
        failure_actor = AuthorizationContext(
            "reviewer", ActorRole.REVIEWER, failure_ctx.workspace_id
        )
        with pytest.raises(RecoveryPlanningError):
            RecoveryPlanner(db).approve_plan(failure_ctx, job_id, failure_actor)
        db.rollback()
        RecoveryPlanner(db).record_failure(
            failure_ctx, job_id, failure_actor, "approve"
        )
        db.commit()
    failure_engine.dispose()

    second_engine = create_engine(url)
    with Session(second_engine) as db:
        ctx = MemoryGateway(db).resolve_workspace(key)
        reviewer = AuthorizationContext(
            "reviewer", ActorRole.REVIEWER, ctx.workspace_id
        )
        job = RecoveryPlanner(db).get_plan(ctx, job_id, reviewer)
        members = db.scalars(
            select(GenerationClaimVersion.version_id).where(
                GenerationClaimVersion.generation_id == candidate_id,
                GenerationClaimVersion.workspace_id == ctx.workspace_id,
            )
        ).all()
        assert job.candidate_generation_id == candidate_id
        assert (
            set(members) == {legitimate_id, unaffected_id}
            and contaminated_id not in members
        )
        assert db.get(ClaimVersion, contaminated_id).value == "999999"
        assert (
            db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id == active_id
        )
        assert {
            item.operation
            for item in db.scalars(
                select(MemorySecurityAudit).where(
                    MemorySecurityAudit.workspace_id == ctx.workspace_id,
                    MemorySecurityAudit.target_id == job_id,
                )
            ).all()
        } >= {
            "recovery_plan_created",
            "recovery_plan_approved",
            "recovery_candidate_created",
            "recovery_retrieval_membership_verified",
            "recovery_approve_failed",
        }
    second_engine.dispose()


@pytest.mark.integration
def test_candidate_preserves_unaffected_membership_and_historical_retrieval():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            gateway = MemoryGateway(db)
            ctx = gateway.get_or_create_workspace(f"recovery-selective-{uuid4()}")
            reviewer = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            old_source = gateway.register_source(
                ctx, "old.txt", "document", b"old reviewed evidence"
            )
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "123456", old_source.id
            )
            gateway.review_source_trust(
                ctx, old_source.id, "verified", reviewer, "review", "fixture:old"
            )
            old = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "123456", old_source.id
            )
            new_source = gateway.register_source(
                ctx, "new.txt", "document", b"later disputed evidence"
            )
            gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "999999", new_source.id
            )
            gateway.review_source_trust(
                ctx, new_source.id, "verified", reviewer, "review", "fixture:new"
            )
            suspect = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "999999", new_source.id
            )
            unaffected = gateway.append_claim_version(
                ctx, "supplier.acme", "address", "Warehouse A", old_source.id
            )
            active = gateway.create_candidate_generation(
                ctx, [suspect.id, unaffected.id]
            )
            gateway.activate_generation(ctx, active.id, TrustLevel.VERIFIED)
            historical = gateway.retrieve_with_provenance(
                ctx, "before-repair", "supplier details"
            )
            historical_ids = [item.version_id for item in historical.memories]
            case = InvestigationService(db).create(
                ctx, "claim_version", suspect.id, "review suspicious account", reviewer
            )
            planner = RecoveryPlanner(db)
            job = planner.create_plan(ctx, case.id, reviewer)
            planner.approve_plan(ctx, job.id, reviewer)
            candidate = planner.build_candidate(ctx, job.id, reviewer)
            membership = set(
                db.scalars(
                    select(GenerationClaimVersion.version_id).where(
                        GenerationClaimVersion.generation_id == candidate.id
                    )
                ).all()
            )
            assert membership == {old.id, unaffected.id}
            assert suspect.id not in membership
            assert set(
                db.get(
                    RetrievalEvent, historical.retrieval_event_id
                ).retrieved_version_ids
            ) == set(historical_ids)
            assert (
                db.get(MemoryWorkspace, ctx.workspace_id).active_generation_id
                == active.id
            )
            assert {item.value for item in gateway.get_active_versions(ctx)} == {
                "999999",
                "Warehouse A",
            }
        transaction.rollback()
    engine.dispose()


@pytest.mark.integration
def test_verified_flag_without_review_audit_is_not_a_replacement():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            ctx, old_source, old, _, _, _ = _record_decision_chain(db)
            gateway = MemoryGateway(db)
            reviewer = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            later = Source(
                workspace_id=ctx.workspace_id,
                filename="later.txt",
                source_type="document",
                sha256=uuid4().hex * 2,
                trust_status="verified",
            )
            db.add(later)
            db.flush()
            suspect = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "999999", later.id
            )
            active = gateway.create_candidate_generation(ctx, [suspect.id])
            gateway.activate_generation(ctx, active.id, TrustLevel.VERIFIED)
            case = InvestigationService(db).create(
                ctx, "claim_version", suspect.id, "Review", reviewer
            )
            preview = RecoveryPlanner(db).preview(ctx, case.id, reviewer)
            assert preview["actions"][0]["action"] == "REQUIRE_MANUAL_REVIEW"
            assert preview["actions"][0]["replacement_version_id"] is None
            assert (
                old_source.trust_status == "verified" and old.trust_status == "verified"
            )
        transaction.rollback()
    engine.dispose()


@pytest.mark.integration
def test_preview_rejects_suspect_absent_from_active_memory():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")
    engine = create_engine(url)
    with engine.connect() as connection:
        transaction = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as db:
            ctx, _, _, _, _, _ = _record_decision_chain(db)
            gateway = MemoryGateway(db)
            reviewer = AuthorizationContext(
                "reviewer", ActorRole.REVIEWER, ctx.workspace_id
            )
            new_source = gateway.register_source(
                ctx, "other.txt", "document", b"unactivated lower trust evidence"
            )
            unactivated = gateway.append_claim_version(
                ctx, "supplier.acme", "bank_account", "999999", new_source.id
            )
            case = InvestigationService(db).create(
                ctx, "claim_version", unactivated.id, "Investigate", reviewer
            )
            with pytest.raises(
                RecoveryPlanningError, match="No suspicious claim version"
            ):
                RecoveryPlanner(db).preview(ctx, case.id, reviewer)
        transaction.rollback()
    engine.dispose()
