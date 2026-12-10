"""Fail-closed preflight validation for Phase F recovery replay evidence.

Preflight validates observational replay evidence only.

IMPORTANT:
    A passing preflight is NOT an authoritative verification decision.
    Independent reviewer approval and database privilege separation
    are required before recovery activation can be considered.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from app.recovery.replay_integrity import replay_fixture_digest

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

_REQUIRED_KINDS = frozenset({"impacted", "benign"})


@dataclass(frozen=True)
class ReplayPreflightDecision:
    complete: bool
    authoritative: bool
    reasons: tuple[str, ...]
    checked_fixture_count: int
    checked_result_count: int


def _valid_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_PATTERN.fullmatch(value))


def _identifier(value: Any) -> str | None:
    if value is None:
        return None

    result = str(value)
    return result if result else None


def assess_replay_preflight(
    *,
    workspace_id: str,
    recovery_job_id: str,
    candidate_generation_id: str,
    candidate_fingerprint: str,
    fixtures: Iterable[Any],
    results: Iterable[Any],
) -> ReplayPreflightDecision:
    """Check replay evidence consistency without granting authority.

    The caller must obtain fixtures and results from a trusted,
    workspace-scoped database query. This function cannot prove
    their independent reviewer approval or exhaustiveness.
    """

    fixture_list = list(fixtures)
    result_list = list(results)
    reasons: set[str] = set()

    if not _valid_digest(candidate_fingerprint):
        reasons.add("INVALID_CURRENT_CANDIDATE_FINGERPRINT")

    expected_workspace = _identifier(workspace_id)
    expected_job = _identifier(recovery_job_id)
    expected_candidate = _identifier(candidate_generation_id)

    if not all((expected_workspace, expected_job, expected_candidate)):
        reasons.add("INVALID_PREFLIGHT_CONTEXT")

    fixtures_by_id: dict[str, Any] = {}
    kinds: set[str] = set()

    for fixture in fixture_list:
        fixture_id = _identifier(getattr(fixture, "id", None))

        if fixture_id is None:
            reasons.add("INVALID_FIXTURE_ID")
            continue

        if fixture_id in fixtures_by_id:
            reasons.add("DUPLICATE_REPLAY_FIXTURE")
            continue

        fixtures_by_id[fixture_id] = fixture

        if _identifier(getattr(fixture, "workspace_id", None)) != expected_workspace:
            reasons.add("FIXTURE_WORKSPACE_MISMATCH")

        if _identifier(getattr(fixture, "recovery_job_id", None)) != expected_job:
            reasons.add("FIXTURE_JOB_MISMATCH")

        kind = getattr(fixture, "kind", None)

        if kind not in _REQUIRED_KINDS:
            reasons.add("INVALID_REPLAY_KIND")
        else:
            kinds.add(kind)

    if "impacted" not in kinds:
        reasons.add("IMPACTED_REPLAY_MISSING")

    if "benign" not in kinds:
        reasons.add("BENIGN_REPLAY_MISSING")

    results_by_fixture: dict[str, Any] = {}

    for result in result_list:
        result_workspace = _identifier(getattr(result, "workspace_id", None))

        if result_workspace != expected_workspace:
            reasons.add("RESULT_WORKSPACE_MISMATCH")

        result_candidate = _identifier(getattr(result, "candidate_generation_id", None))

        if result_candidate != expected_candidate:
            reasons.add("RESULT_CANDIDATE_MISMATCH")

        fixture_id = _identifier(getattr(result, "fixture_id", None))

        if fixture_id is None or fixture_id not in fixtures_by_id:
            reasons.add("UNRECOGNIZED_REPLAY_RESULT")
            continue

        if fixture_id in results_by_fixture:
            reasons.add("DUPLICATE_REPLAY_RESULT")
            continue

        results_by_fixture[fixture_id] = result

        if getattr(result, "outcome", None) != "passed":
            reasons.add("REPLAY_RESULT_NOT_PASSED")

        if getattr(result, "verification_run_id", None) is not None:
            reasons.add("UNEXPECTED_VERIFICATION_RUN_BINDING")

        assertions = getattr(result, "assertions", None)

        if (
            not isinstance(assertions, dict)
            or assertions.get("authoritative") is not False
            or assertions.get("review_validation_pending") is not True
        ):
            reasons.add("INVALID_OBSERVATIONAL_ASSERTIONS")

        stored_candidate_fingerprint = getattr(
            result,
            "candidate_fingerprint",
            None,
        )

        if (
            not _valid_digest(stored_candidate_fingerprint)
            or stored_candidate_fingerprint != candidate_fingerprint
        ):
            reasons.add("STALE_CANDIDATE_FINGERPRINT")

        stored_fixture_digest = getattr(
            result,
            "fixture_digest",
            None,
        )

        try:
            expected_fixture_digest = replay_fixture_digest(fixtures_by_id[fixture_id])
        except (TypeError, ValueError, AttributeError):
            reasons.add("INVALID_REPLAY_FIXTURE_CONTENT")
            continue

        if (
            not _valid_digest(stored_fixture_digest)
            or stored_fixture_digest != expected_fixture_digest
        ):
            reasons.add("STALE_REPLAY_FIXTURE_DIGEST")

    missing_results = set(fixtures_by_id) - set(results_by_fixture)

    if missing_results:
        reasons.add("REPLAY_RESULTS_MISSING")

    if not fixture_list:
        reasons.add("REPLAY_FIXTURES_MISSING")

    if not result_list:
        reasons.add("REPLAY_RESULTS_MISSING")

    return ReplayPreflightDecision(
        complete=not reasons,
        authoritative=False,
        reasons=tuple(sorted(reasons)),
        checked_fixture_count=len(fixture_list),
        checked_result_count=len(result_list),
    )
