"""Canonical fingerprints for Phase F replay fixtures.

A digest binds data to an observation but is not proof of
reviewer approval, immutability, or database privilege separation.
"""

from __future__ import annotations

import hashlib
import json

from app.database.models import RecoveryReplayFixture


def replay_fixture_digest(fixture: RecoveryReplayFixture) -> str:
    """Hash all fixture fields relevant to replay authorization."""

    payload = {
        "schema": "recovery-replay-fixture-v1",
        "id": fixture.id,
        "workspace_id": fixture.workspace_id,
        "recovery_job_id": fixture.recovery_job_id,
        "original_retrieval_id": fixture.original_retrieval_id,
        "kind": fixture.kind,
        "question": fixture.question,
        "task_filters": fixture.task_filters,
        "expected": fixture.expected,
        "review_evidence": fixture.review_evidence,
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
