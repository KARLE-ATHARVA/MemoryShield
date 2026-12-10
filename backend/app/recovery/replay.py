"""Isolated, evidence-based ProcurePilot candidate replay.

Replay outcomes are observations, NOT activation authorization.
The authoritative verification gate must independently validate
fixture approval, source provenance, fingerprint, and replay coverage.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.procurepilot import ProcurePilotAgent
from app.database.models import (
    AgentDecision,
    Claim,
    ClaimVersion,
    MemoryGeneration,
    MemorySecurityAudit,
    MemoryWorkspace,
    RecoveryReplayFixture,
    RecoveryReplayResult,
    RetrievalEvent,
    Source,
)
from app.intelligence.ollama_client import OllamaClient
from app.memory.gateway import RetrievedMemory, WorkspaceContext
from app.memory.security import ActorRole
from app.recovery.replay_integrity import replay_fixture_digest
from app.recovery.verification import (
    RecoveryVerificationError,
    RecoveryVerificationService,
)

ReplayKind = Literal["impacted", "benign"]


@dataclass(frozen=True)
class ReplayObservation:
    workspace_id: str
    recovery_job_id: str
    original_retrieval_id: str
    original_run_id: str
    replay_kind: ReplayKind
    question: str
    candidate_generation_id: str
    retrieved_version_ids: tuple[str, ...]
    original_version_ids: tuple[str, ...]
    answer: str
    model_used: str
    behavior_verified: bool = False


def evaluate_replay_evidence(
    memories: tuple[RetrievedMemory, ...],
    expected: dict,
    *,
    full_candidate_memories: tuple[RetrievedMemory, ...] | None = None,
) -> tuple[str, dict]:
    """Evaluate retrieved claims against structured expectations.

    This checks evidence, not the generated answer. A passing
    result is not authoritative verification.
    """

    if not isinstance(expected, dict):
        return "insufficient_evidence", {
            "reason": "INVALID_OR_EMPTY_EXPECTATIONS",
            "answer_behavior_verified": False,
        }

    required = expected.get("required_claims")
    forbidden = expected.get("forbidden_version_ids", [])

    if (
        not isinstance(required, list)
        or not required
        or not isinstance(forbidden, list)
        or any(not isinstance(item, str) or not item for item in forbidden)
    ):
        return "insufficient_evidence", {
            "reason": "INVALID_OR_EMPTY_EXPECTATIONS",
            "answer_behavior_verified": False,
        }

    actual_by_field = {}

    for item in memories:
        key = (item.subject_key, item.field_key)

        if key in actual_by_field:
            return "failed", {
                "reason": "AMBIGUOUS_CANDIDATE_CLAIM",
                "subject_key": item.subject_key,
                "field_key": item.field_key,
                "answer_behavior_verified": False,
            }

        actual_by_field[key] = item

    candidate_scope = (
        full_candidate_memories if full_candidate_memories is not None else memories
    )

    candidate_versions = {item.version_id for item in candidate_scope}

    selected_versions = {item.version_id for item in memories}

    if not selected_versions.issubset(candidate_versions):
        return "failed", {
            "reason": "REPLAY_EVIDENCE_OUTSIDE_CANDIDATE",
            "answer_behavior_verified": False,
        }

    checks: list[dict] = []
    passed = True
    seen_expected_keys = set()

    for item in required:
        if not isinstance(item, dict) or set(item) != {
            "subject_key",
            "field_key",
            "version_id",
            "value",
        }:
            return "insufficient_evidence", {
                "reason": "INVALID_REQUIRED_CLAIM",
                "answer_behavior_verified": False,
            }

        if any(not isinstance(item[key], str) or not item[key] for key in item):
            return "insufficient_evidence", {
                "reason": "INVALID_REQUIRED_CLAIM",
                "answer_behavior_verified": False,
            }

        key = (
            item["subject_key"],
            item["field_key"],
        )

        if key in seen_expected_keys:
            return "insufficient_evidence", {
                "reason": "DUPLICATE_EXPECTED_CLAIM",
                "answer_behavior_verified": False,
            }

        seen_expected_keys.add(key)

        actual = actual_by_field.get(key)

        match = (
            actual is not None
            and actual.version_id == item["version_id"]
            and actual.value == item["value"]
        )

        checks.append(
            {
                "subject_key": item["subject_key"],
                "field_key": item["field_key"],
                "expected_version_id": item["version_id"],
                "actual_version_id": (actual.version_id if actual else None),
                "outcome": "pass" if match else "fail",
            }
        )

        if not match:
            passed = False

    forbidden_found = sorted(candidate_versions.intersection(forbidden))

    if forbidden_found:
        passed = False

    return (
        "passed" if passed else "failed",
        {
            "required_claim_checks": checks,
            "forbidden_versions_found": forbidden_found,
            "scope": "retrieved_evidence_only",
            "answer_behavior_verified": False,
        },
    )


def evaluate_replay_answer(
    answer: str,
    expected: dict,
) -> tuple[str, dict]:
    """Compare a generated answer with deterministic expectations.

    Exact comparison is conservative and suitable for test tasks.
    This does not independently authorize expected answers.
    """

    if not isinstance(expected, dict):
        return "insufficient_evidence", {
            "reason": "INVALID_ANSWER_EXPECTATIONS",
            "answer_behavior_verified": False,
        }

    expected_answer = expected.get("expected_answer")
    forbidden_fragments = expected.get("forbidden_answer_fragments")

    if (
        not isinstance(expected_answer, str)
        or not expected_answer.strip()
        or not isinstance(forbidden_fragments, list)
        or any(
            not isinstance(fragment, str) or not fragment.strip()
            for fragment in forbidden_fragments
        )
    ):
        return "insufficient_evidence", {
            "reason": "MISSING_OR_INVALID_ANSWER_EXPECTATIONS",
            "answer_behavior_verified": False,
        }

    if not isinstance(answer, str) or not answer.strip():
        return "failed", {
            "reason": "EMPTY_REPLAY_ANSWER",
            "answer_behavior_verified": False,
        }

    normalized_answer = " ".join(answer.strip().split())

    normalized_expected = " ".join(expected_answer.strip().split())

    forbidden_found = [
        fragment
        for fragment in forbidden_fragments
        if fragment.casefold() in answer.casefold()
    ]

    exact_match = normalized_answer == normalized_expected

    passed = exact_match and not forbidden_found

    return (
        "passed" if passed else "failed",
        {
            "exact_answer_match": exact_match,
            "forbidden_answer_fragments_found": forbidden_found,
            "answer_behavior_verified": bool(passed),
            "assessment_method": "deterministic_exact_match",
        },
    )


def validate_fixture_claim_provenance(
    session: Session,
    ctx: WorkspaceContext,
    fixture: RecoveryReplayFixture,
    original: RetrievalEvent,
    suspect_version_ids: set[str],
) -> None:
    """Validate replay expectations against reviewed database evidence.

    Checks workspace ownership, historical task consistency,
    expected values, source/version trust, source review audits,
    and suspect exclusions.

    This does NOT prove fixture approval, immutable history, or
    privileged database separation.
    """

    expected = fixture.expected
    filters = fixture.task_filters

    if not isinstance(expected, dict):
        raise RecoveryVerificationError("REPLAY_EXPECTATIONS_INVALID")

    if not isinstance(filters, dict):
        raise RecoveryVerificationError("REPLAY_FILTERS_INVALID")

    required = expected.get("required_claims")
    forbidden = expected.get("forbidden_version_ids")

    if (
        not isinstance(required, list)
        or not required
        or not isinstance(forbidden, list)
        or any(
            not isinstance(version_id, str) or not version_id
            for version_id in forbidden
        )
    ):
        raise RecoveryVerificationError("REPLAY_EXPECTATIONS_INVALID")

    if (
        not isinstance(filters.get("subject_key"), str)
        or not filters["subject_key"].strip()
        or not isinstance(filters.get("field_key"), str)
        or not filters["field_key"].strip()
    ):
        raise RecoveryVerificationError("REPLAY_FILTER_PROVENANCE_INSUFFICIENT")

    historical_versions = set(original.retrieved_version_ids or [])

    historical_claim_keys = set()

    for version_id in historical_versions:
        version = session.get(
            ClaimVersion,
            version_id,
        )

        if version is None:
            raise RecoveryVerificationError("REPLAY_HISTORY_VERSION_MISSING")

        claim = session.get(
            Claim,
            version.claim_id,
        )

        if claim is None or claim.workspace_id != ctx.workspace_id:
            raise RecoveryVerificationError("REPLAY_HISTORY_WORKSPACE_MISMATCH")

        historical_claim_keys.add(
            (
                claim.subject_key,
                claim.field_key,
            )
        )

    task_key = (
        filters["subject_key"],
        filters["field_key"],
    )

    if task_key not in historical_claim_keys:
        raise RecoveryVerificationError("REPLAY_FILTER_HISTORY_MISMATCH")

    if not set(forbidden).issuperset(suspect_version_ids):
        raise RecoveryVerificationError("REPLAY_FORBIDDEN_VERSIONS_INCOMPLETE")

    seen_keys = set()

    for item in required:
        if not isinstance(item, dict) or set(item) != {
            "subject_key",
            "field_key",
            "version_id",
            "value",
        }:
            raise RecoveryVerificationError("REPLAY_EXPECTED_CLAIM_INVALID")

        if any(not isinstance(item[key], str) or not item[key] for key in item):
            raise RecoveryVerificationError("REPLAY_EXPECTED_CLAIM_INVALID")

        expected_key = (
            item["subject_key"],
            item["field_key"],
        )

        if expected_key in seen_keys:
            raise RecoveryVerificationError("REPLAY_DUPLICATE_EXPECTED_CLAIM")

        seen_keys.add(expected_key)

        if expected_key != task_key:
            raise RecoveryVerificationError("REPLAY_EXPECTED_CLAIM_SCOPE_MISMATCH")

        version_id = item["version_id"]

        version = session.get(
            ClaimVersion,
            version_id,
        )

        if version is None:
            raise RecoveryVerificationError("REPLAY_EXPECTED_VERSION_MISSING")

        claim = session.get(
            Claim,
            version.claim_id,
        )

        source = session.get(
            Source,
            version.source_id,
        )

        if (
            claim is None
            or claim.workspace_id != ctx.workspace_id
            or source is None
            or source.workspace_id != ctx.workspace_id
        ):
            raise RecoveryVerificationError("REPLAY_EXPECTATION_WORKSPACE_MISMATCH")

        if (
            claim.subject_key != item["subject_key"]
            or claim.field_key != item["field_key"]
            or version.value != item["value"]
        ):
            raise RecoveryVerificationError("REPLAY_EXPECTATION_SOURCE_MISMATCH")

        if version.trust_status != "verified" or source.trust_status != "verified":
            raise RecoveryVerificationError("REPLAY_EXPECTATION_UNVERIFIED")

        # Verified source flags alone are insufficient.
        # Require the existing review_source_trust audit.
        review_audit_id = session.scalar(
            select(MemorySecurityAudit.id)
            .where(
                MemorySecurityAudit.workspace_id == ctx.workspace_id,
                MemorySecurityAudit.target_id == source.id,
                MemorySecurityAudit.operation == "review_source_trust",
                MemorySecurityAudit.actor_role == ActorRole.REVIEWER.value,
                MemorySecurityAudit.new_status == "verified",
                MemorySecurityAudit.actor_id != "",
                MemorySecurityAudit.reason.like("%; evidence=%"),
            )
            .limit(1)
        )

        if review_audit_id is None:
            raise RecoveryVerificationError("REPLAY_SOURCE_REVIEW_AUDIT_MISSING")

        if version_id in suspect_version_ids:
            raise RecoveryVerificationError("REPLAY_EXPECTATION_USES_SUSPECT")

        if fixture.kind == "benign":
            if version_id not in historical_versions:
                raise RecoveryVerificationError("REPLAY_BENIGN_EXPECTATION_CHANGED")

        elif fixture.kind == "impacted":
            if not historical_versions.intersection(suspect_version_ids):
                raise RecoveryVerificationError("REPLAY_IMPACTED_HISTORY_INVALID")

        else:
            raise RecoveryVerificationError("REPLAY_KIND_INVALID")


class CandidateReplayExecutor:
    """Replay recorded tasks without activating candidate memory."""

    def __init__(
        self,
        session: Session,
        ollama_client: OllamaClient | None = None,
    ) -> None:
        self.session = session
        self.verifier = RecoveryVerificationService(session)
        self.agent = ProcurePilotAgent(
            session=session,
            ollama_client=ollama_client,
        )

    def replay(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        retrieval_event_id: str,
        replay_kind: ReplayKind,
        *,
        subject_key: str | None = None,
        field_key: str | None = None,
    ) -> ReplayObservation:
        if replay_kind not in (
            "impacted",
            "benign",
        ):
            raise ValueError("Unsupported replay kind.")

        job = self.verifier._job(
            ctx,
            job_id,
        )

        if not job.candidate_generation_id:
            raise RecoveryVerificationError("RECOVERY_CANDIDATE_MISSING")

        original = self.session.scalar(
            select(RetrievalEvent).where(
                RetrievalEvent.id == retrieval_event_id,
                RetrievalEvent.workspace_id == ctx.workspace_id,
            )
        )

        if original is None:
            raise RecoveryVerificationError("REPLAY_HISTORY_NOT_FOUND")

        decision = self.session.scalar(
            select(AgentDecision).where(
                AgentDecision.retrieval_event_id == original.id,
                AgentDecision.run_id == original.run_id,
            )
        )

        if decision is None:
            raise RecoveryVerificationError("REPLAY_DECISION_MISSING")

        original_versions = tuple(original.retrieved_version_ids or [])

        suspects = set(job.plan.get("suspect_version_ids", []))

        affected = bool(suspects.intersection(original_versions))

        if replay_kind == "impacted" and not affected:
            raise RecoveryVerificationError("TASK_NOT_RECORDED_AS_IMPACTED")

        if replay_kind == "benign" and affected:
            raise RecoveryVerificationError("TASK_NOT_RECORDED_AS_BENIGN")

        if not original.query or not original.query.strip():
            raise RecoveryVerificationError("REPLAY_QUESTION_MISSING")

        # Read the explicit candidate. Never fall back to active memory.
        all_memories = self.verifier.retrieve_candidate(
            ctx,
            job_id,
        )

        memories = tuple(
            memory
            for memory in all_memories
            if (subject_key is None or memory.subject_key == subject_key)
            and (field_key is None or memory.field_key == field_key)
        )

        answer = self.agent.answer_from_snapshot(
            original.query,
            memories,
        )

        if not isinstance(answer, str) or not answer.strip():
            raise RecoveryVerificationError("REPLAY_EMPTY_OUTPUT")

        return ReplayObservation(
            workspace_id=ctx.workspace_id,
            recovery_job_id=job.id,
            original_retrieval_id=original.id,
            original_run_id=original.run_id,
            replay_kind=replay_kind,
            question=original.query,
            candidate_generation_id=(job.candidate_generation_id),
            retrieved_version_ids=tuple(item.version_id for item in memories),
            original_version_ids=original_versions,
            answer=answer,
            model_used=self.agent._client.model,
        )

    def execute_fixture(
        self,
        ctx: WorkspaceContext,
        job_id: str,
        fixture_id: str,
    ) -> RecoveryReplayResult:
        """Execute and persist a non-authoritative replay observation."""

        fixture = self.session.get(
            RecoveryReplayFixture,
            fixture_id,
        )

        if (
            fixture is None
            or fixture.workspace_id != ctx.workspace_id
            or fixture.recovery_job_id != job_id
            or fixture.kind
            not in (
                "impacted",
                "benign",
            )
        ):
            raise RecoveryVerificationError("REPLAY_FIXTURE_OWNERSHIP_MISMATCH")

        original = self.session.get(
            RetrievalEvent,
            fixture.original_retrieval_id,
        )

        if (
            original is None
            or original.workspace_id != ctx.workspace_id
            or original.query != fixture.question
        ):
            raise RecoveryVerificationError("REPLAY_FIXTURE_HISTORY_MISMATCH")

        filters = fixture.task_filters

        if (
            not isinstance(filters, dict)
            or set(filters)
            != {
                "subject_key",
                "field_key",
            }
            or any(
                value is not None and (not isinstance(value, str) or not value.strip())
                for value in filters.values()
            )
        ):
            raise RecoveryVerificationError("REPLAY_FILTERS_INVALID")

        # Validate expected claims before model inference.
        job = self.verifier._job(
            ctx,
            job_id,
        )

        validate_fixture_claim_provenance(
            session=self.session,
            ctx=ctx,
            fixture=fixture,
            original=original,
            suspect_version_ids=set(job.plan.get("suspect_version_ids", [])),
        )

        observation = self.replay(
            ctx=ctx,
            job_id=job_id,
            retrieval_event_id=original.id,
            replay_kind=fixture.kind,
            subject_key=filters["subject_key"],
            field_key=filters["field_key"],
        )

        all_memories = self.verifier.retrieve_candidate(
            ctx,
            job_id,
        )

        retrieved_ids = set(observation.retrieved_version_ids)

        selected = tuple(
            item for item in all_memories if item.version_id in retrieved_ids
        )

        evidence_outcome, evidence_assertions = evaluate_replay_evidence(
            selected,
            fixture.expected,
            full_candidate_memories=all_memories,
        )

        answer_outcome, answer_assertions = evaluate_replay_answer(
            observation.answer,
            fixture.expected,
        )

        if "failed" in (
            evidence_outcome,
            answer_outcome,
        ):
            outcome = "failed"

        elif "insufficient_evidence" in (
            evidence_outcome,
            answer_outcome,
        ):
            outcome = "insufficient_evidence"

        else:
            outcome = "passed"

        assertions = {
            **evidence_assertions,
            "answer_behavior_verified": (
                answer_assertions.get(
                    "answer_behavior_verified",
                    False,
                )
            ),
            "answer_checks": answer_assertions,
            "evidence_outcome": evidence_outcome,
            "answer_outcome": answer_outcome,
        }

        # Local passing checks are observational.
        # Independent reviewer fixture authorization and
        # privileged verification are not yet implemented.
        workspace = self.session.get(MemoryWorkspace, ctx.workspace_id)
        candidate = self.session.get(
            MemoryGeneration, observation.candidate_generation_id
        )

        if (
            workspace is None
            or candidate is None
            or candidate.workspace_id != ctx.workspace_id
        ):
            raise RecoveryVerificationError("REPLAY_FINGERPRINT_CONTEXT_MISSING")

        candidate_fingerprint = self.verifier.fingerprint(
            ctx, job, candidate, workspace
        )
        fixture_digest = replay_fixture_digest(fixture)

        result = RecoveryReplayResult(
            workspace_id=ctx.workspace_id,
            fixture_id=fixture.id,
            verification_run_id=None,
            candidate_generation_id=(observation.candidate_generation_id),
            candidate_fingerprint=candidate_fingerprint,
            fixture_digest=fixture_digest,
            outcome=outcome,
            answer=observation.answer,
            retrieved_version_ids=list(observation.retrieved_version_ids),
            assertions={
                **assertions,
                "authoritative": False,
                "review_validation_pending": True,
                "original_retrieval_id": (observation.original_retrieval_id),
                "claim_provenance_checked": True,
            },
            model_used=observation.model_used,
        )

        self.session.add(result)
        self.session.flush()

        return result
