"""Investigator authorization and case lifecycle API integration tests."""

import json
from hashlib import sha256

import pytest

from tests.test_memory_api import activate_verified_memory, api_env  # noqa: F401


@pytest.mark.integration
def test_reviewer_case_lifecycle_and_agent_denial(api_env, monkeypatch):  # noqa: F811
    token = "reviewer-only-test-token"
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
    _, version_id = activate_verified_memory(api_env)
    payload = {
        "workspace_key": api_env["workspace_key"],
        "suspect_node_type": "claim_version",
        "suspect_node_id": version_id,
        "reason": "Investigate evidence",
    }
    client = api_env["client"]
    assert (
        client.post(
            "/api/investigations", json=payload, headers=api_env["headers"]
        ).status_code
        == 401
    )
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post("/api/investigations", json=payload, headers=headers)
    assert created.status_code == 201, created.text
    case_id = created.json()["investigation_id"]
    case = client.get(
        f"/api/investigations/{case_id}",
        params={"workspace_key": api_env["workspace_key"]},
        headers=headers,
    )
    assert case.status_code == 200 and case.json()["actor_id"] == "reviewer"
    graph = client.post(
        f"/api/investigations/{case_id}/trace",
        params={"workspace_key": api_env["workspace_key"]},
        json={"direction": "upstream"},
        headers=headers,
    )
    assert graph.status_code == 200 and graph.json()["edges"]
    denied = client.get(
        f"/api/investigations/{case_id}",
        params={"workspace_key": api_env["other_key"]},
        headers=headers,
    )
    assert denied.status_code == 403
    invalid = client.post(
        f"/api/investigations/{case_id}/trace",
        params={"workspace_key": api_env["workspace_key"]},
        json={"direction": "downstream", "max_depth": 33},
        headers=headers,
    )
    assert invalid.status_code == 422
