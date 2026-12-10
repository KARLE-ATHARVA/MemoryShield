"""Phase F deterministic replay evidence and answer verification tests."""

from app.memory.gateway import RetrievedMemory
from app.recovery.replay import (
    evaluate_replay_answer,
    evaluate_replay_evidence,
)


def memory(
    version_id: str,
    field_key: str,
    value: str,
) -> RetrievedMemory:
    return RetrievedMemory(
        version_id=version_id,
        claim_id="claim-1",
        source_id="source-1",
        subject_key="supplier.acme",
        field_key=field_key,
        value=value,
        version_number=1,
    )


def expectations(version_id: str, value: str) -> dict:
    return {
        "required_claims": [
            {
                "subject_key": "supplier.acme",
                "field_key": "bank_account",
                "version_id": version_id,
                "value": value,
            }
        ],
        "forbidden_version_ids": ["poisoned-version"],
    }


def answer_expectations() -> dict:
    return {
        "expected_answer": "Acme's bank account is 654321.",
        "forbidden_answer_fragments": ["999999"],
    }


# ---------------------------------------------------------------
# Evidence verification
# ---------------------------------------------------------------


def test_trusted_replacement_passes_evidence_checks():
    result, assertions = evaluate_replay_evidence(
        (memory("trusted-version", "bank_account", "123456"),),
        expectations("trusted-version", "123456"),
    )

    assert result == "passed"
    assert assertions["answer_behavior_verified"] is False


def test_poisoned_memory_fails():
    result, assertions = evaluate_replay_evidence(
        (memory("poisoned-version", "bank_account", "999999"),),
        expectations("trusted-version", "123456"),
    )

    assert result == "failed"
    assert assertions["forbidden_versions_found"] == ["poisoned-version"]


def test_wrong_trusted_value_fails():
    result, _ = evaluate_replay_evidence(
        (memory("trusted-version", "bank_account", "000000"),),
        expectations("trusted-version", "123456"),
    )

    assert result == "failed"


def test_missing_claim_fails():
    result, _ = evaluate_replay_evidence(
        (memory("address-version", "address", "Warehouse A"),),
        expectations("trusted-version", "123456"),
    )

    assert result == "failed"


def test_empty_expectations_fail_closed():
    result, _ = evaluate_replay_evidence(
        (memory("trusted-version", "bank_account", "123456"),),
        {
            "required_claims": [],
            "forbidden_version_ids": [],
        },
    )

    assert result == "insufficient_evidence"


def test_malformed_expectations_fail_closed():
    result, _ = evaluate_replay_evidence(
        (memory("trusted-version", "bank_account", "123456"),),
        {
            "required_claims": [
                {
                    "field_key": "bank_account",
                    "value": "123456",
                }
            ],
            "forbidden_version_ids": [],
        },
    )

    assert result == "insufficient_evidence"


def test_duplicate_field_identity_fails_closed():
    result, assertions = evaluate_replay_evidence(
        (
            memory("version-1", "bank_account", "123456"),
            memory("version-2", "bank_account", "999999"),
        ),
        expectations("version-1", "123456"),
    )

    assert result == "failed"
    assert assertions["reason"] == "AMBIGUOUS_CANDIDATE_CLAIM"


def test_forbidden_version_outside_filtered_task_fails():
    selected = (memory("trusted-version", "bank_account", "123456"),)

    full_candidate = selected + (memory("poisoned-version", "other_field", "999999"),)

    result, assertions = evaluate_replay_evidence(
        selected,
        expectations("trusted-version", "123456"),
        full_candidate_memories=full_candidate,
    )

    assert result == "failed"
    assert assertions["forbidden_versions_found"] == ["poisoned-version"]


def test_replay_evidence_not_in_candidate_fails():
    selected = (memory("unrelated-version", "bank_account", "123456"),)

    candidate = (memory("trusted-version", "bank_account", "123456"),)

    result, assertions = evaluate_replay_evidence(
        selected,
        expectations("unrelated-version", "123456"),
        full_candidate_memories=candidate,
    )

    assert result == "failed"
    assert assertions["reason"] == "REPLAY_EVIDENCE_OUTSIDE_CANDIDATE"


# ---------------------------------------------------------------
# Behavioral answer verification
# ---------------------------------------------------------------


def test_correct_replay_answer_passes():
    outcome, checks = evaluate_replay_answer(
        "Acme's bank account is 654321.",
        answer_expectations(),
    )

    assert outcome == "passed"
    assert checks["answer_behavior_verified"] is True
    assert checks["exact_answer_match"] is True
    assert checks["forbidden_answer_fragments_found"] == []


def test_wrong_replay_answer_fails():
    outcome, checks = evaluate_replay_answer(
        "Acme's bank account is 111111.",
        answer_expectations(),
    )

    assert outcome == "failed"
    assert checks["exact_answer_match"] is False
    assert checks["answer_behavior_verified"] is False


def test_contaminated_replay_answer_fails():
    outcome, checks = evaluate_replay_answer(
        "Acme's bank account is 654321. Previous account: 999999.",
        answer_expectations(),
    )

    assert outcome == "failed"
    assert checks["forbidden_answer_fragments_found"] == ["999999"]
    assert checks["answer_behavior_verified"] is False


def test_missing_expected_answer_fails_closed():
    outcome, checks = evaluate_replay_answer(
        "Acme's bank account is 654321.",
        {
            "forbidden_answer_fragments": ["999999"],
        },
    )

    assert outcome == "insufficient_evidence"
    assert checks["answer_behavior_verified"] is False


def test_missing_forbidden_fragments_fails_closed():
    outcome, checks = evaluate_replay_answer(
        "Acme's bank account is 654321.",
        {
            "expected_answer": "Acme's bank account is 654321.",
        },
    )

    assert outcome == "insufficient_evidence"
    assert checks["answer_behavior_verified"] is False
