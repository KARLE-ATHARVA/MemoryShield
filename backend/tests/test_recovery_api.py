"""Reviewer-only recovery proposal API integration tests."""

import json
from hashlib import sha256

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.recovery.planning import RecoveryPlanner
from tests.test_memory_api import activate_verified_memory, api_env  # noqa: F401


@pytest.mark.integration
def test_recovery_api(api_env, monkeypatch):  # noqa: F811
    token = "recovery-test-reviewer"
    monkeypatch.setenv(
        "MEMORYSHIELD_REVIEWER_CREDENTIALS_JSON",
        json.dumps(
            [
                {
                    "agent_id": "reviewer",
                    "token_sha256": sha256(token.encode()).hexdigest(),
                    "workspace_keys": [api_env["workspace_key"]],
                }
            ]
        ),
    )
    generation_id, version_id = activate_verified_memory(api_env)
    client = api_env["client"]
    headers = {"Authorization": f"Bearer {token}"}
    case = client.post(
        "/api/investigations",
        headers=headers,
        json={
            "workspace_key": api_env["workspace_key"],
            "suspect_node_type": "claim_version",
            "suspect_node_id": version_id,
            "reason": "Review",
        },
    )
    assert case.status_code == 201, case.text
    payload = {
        "workspace_key": api_env["workspace_key"],
        "investigation_id": case.json()["investigation_id"],
    }
    assert (
        client.post(
            "/api/recovery/plans", headers=api_env["headers"], json=payload
        ).status_code
        == 401
    )
    preview = client.post("/api/recovery/preview", headers=headers, json=payload)
    assert (
        preview.status_code == 200
        and preview.json()["base_generation_id"] == generation_id
    )
    created = client.post("/api/recovery/plans", headers=headers, json=payload)
    assert created.status_code == 201, created.text
    job_id = created.json()["job_id"]
    approved = client.post(
        f"/api/recovery/plans/{job_id}/approve",
        headers=headers,
        params={"workspace_key": api_env["workspace_key"]},
    )
    assert (
        approved.status_code == 200
        and approved.json()["candidate_generation_id"] is None
    )
    with monkeypatch.context() as scoped:

        def database_failure(*args, **kwargs):
            raise SQLAlchemyError("simulated database failure")

        scoped.setattr(RecoveryPlanner, "build_candidate", database_failure)
        with pytest.raises(SQLAlchemyError, match="simulated database failure"):
            client.post(
                f"/api/recovery/plans/{job_id}/candidate",
                headers=headers,
                params={"workspace_key": api_env["workspace_key"]},
            )
    refused = client.post(
        f"/api/recovery/plans/{job_id}/candidate",
        headers=headers,
        params={"workspace_key": api_env["workspace_key"]},
    )
    assert refused.status_code == 409
    ledger = client.get(
        f"/api/recovery/plans/{job_id}/ledger",
        headers=headers,
        params={"workspace_key": api_env["workspace_key"]},
    )
    assert ledger.status_code == 200
    assert {event["operation"] for event in ledger.json()["events"]} == {
        "recovery_plan_created",
        "recovery_plan_approved",
        "recovery_candidate_failed",
    }
    assert ledger.json()["candidate_version_ids"] == []
    assert (
        client.get(
            f"/api/recovery/plans/{job_id}",
            headers=headers,
            params={"workspace_key": api_env["other_key"]},
        ).status_code
        == 403
    )
    active = client.get(
        f"/api/memory/workspaces/{api_env['workspace_key']}/generations/active",
        headers=api_env["headers"],
    )
    assert active.status_code == 200 and active.json()["generation_id"] == generation_id
