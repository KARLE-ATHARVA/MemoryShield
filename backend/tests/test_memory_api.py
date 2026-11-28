"""B2.5.3 integration tests for authenticated memory APIs."""

import json
import os
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.memory import get_db
from app.database.models import Source
from app.main import app
from app.memory.gateway import MemoryGateway
from app.memory.policy import TrustLevel

TOKEN = "test-only-agent-credential"


@pytest.fixture
def api_env(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")

    if not url or make_url(url).database != "memoryshield_test":
        pytest.fail("Requires isolated memoryshield_test database.")

    engine = create_engine(url)
    connection = engine.connect()
    outer_transaction = connection.begin()

    workspace_key = f"api-test-{uuid4()}"
    other_key = f"api-other-{uuid4()}"

    credentials = [
        {
            "agent_id": "procurepilot",
            "token_sha256": sha256(TOKEN.encode()).hexdigest(),
            "workspace_keys": [workspace_key],
        }
    ]

    monkeypatch.setenv(
        "MEMORYSHIELD_AGENT_CREDENTIALS_JSON",
        json.dumps(credentials),
    )

    def override_db():
        with Session(
            bind=connection,
            join_transaction_mode="create_savepoint",
        ) as session:
            yield session

    app.dependency_overrides[get_db] = override_db

    try:
        with Session(
            bind=connection,
            join_transaction_mode="create_savepoint",
        ) as session:
            gateway = MemoryGateway(session)
            gateway.get_or_create_workspace(workspace_key)
            gateway.get_or_create_workspace(other_key)
            session.commit()

        with TestClient(app) as client:
            yield {
                "client": client,
                "connection": connection,
                "workspace_key": workspace_key,
                "other_key": other_key,
                "headers": {
                    "Authorization": f"Bearer {TOKEN}",
                },
            }
    finally:
        app.dependency_overrides.clear()
        outer_transaction.rollback()
        connection.close()
        engine.dispose()


def retrieve_payload(workspace_key):
    return {
        "workspace_key": workspace_key,
        "run_id": "api-agent-run-001",
        "query": "Find supplier bank account",
        "subject_key": "supplier.acme",
        "field_key": "bank_account",
    }


def activate_verified_memory(env):
    with Session(
        bind=env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.resolve_workspace(env["workspace_key"])

        source = Source(
            workspace_id=ctx.workspace_id,
            filename="test-evidence.txt",
            source_type="document",
            sha256=uuid4().hex * 2,
            trust_status="verified",
        )
        session.add(source)
        session.flush()

        version = gateway.append_claim_version(
            ctx,
            "supplier.acme",
            "bank_account",
            "123456",
            source.id,
        )

        candidate = gateway.create_candidate_generation(ctx, [version.id])
        gateway.activate_generation(
            ctx,
            candidate.id,
            source_trust=TrustLevel.VERIFIED,
        )
        session.commit()

        return candidate.id, version.id


@pytest.mark.integration
def test_missing_token_is_rejected(api_env):
    response = api_env["client"].post(
        "/api/memory/retrieve",
        json=retrieve_payload(api_env["workspace_key"]),
    )
    assert response.status_code == 401


@pytest.mark.integration
def test_invalid_token_is_rejected(api_env):
    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers={"Authorization": "Bearer wrong-token"},
        json=retrieve_payload(api_env["workspace_key"]),
    )
    assert response.status_code == 401


@pytest.mark.integration
def test_unauthorized_workspace_is_rejected(api_env):
    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["other_key"]),
    )
    assert response.status_code == 403


@pytest.mark.integration
def test_authorized_empty_retrieval_is_logged(api_env):
    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["memories"] == []
    assert body["generation_id"] is None
    assert body["retrieval_event_id"]


@pytest.mark.integration
def test_authorized_active_retrieval_returns_only_memory(api_env):
    generation_id, version_id = activate_verified_memory(api_env)

    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text
    body = response.json()

    assert body["generation_id"] == generation_id
    assert len(body["memories"]) == 1
    assert body["memories"][0]["version_id"] == version_id
    assert body["memories"][0]["value"] == "123456"


@pytest.mark.integration
def test_decision_links_to_authorized_retrieval(api_env):
    retrieval = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )
    assert retrieval.status_code == 200

    event_id = retrieval.json()["retrieval_event_id"]

    decision = api_env["client"].post(
        "/api/memory/decisions",
        headers=api_env["headers"],
        json={
            "workspace_key": api_env["workspace_key"],
            "run_id": "api-agent-run-001",
            "retrieval_event_id": event_id,
            "output": "No active supplier memory available.",
        },
    )

    assert decision.status_code == 201, decision.text
    assert decision.json()["retrieval_event_id"] == event_id
    assert decision.json()["decision_id"]


@pytest.mark.integration
def test_decision_with_wrong_run_id_is_rejected(api_env):
    retrieval = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    event_id = retrieval.json()["retrieval_event_id"]

    response = api_env["client"].post(
        "/api/memory/decisions",
        headers=api_env["headers"],
        json={
            "workspace_key": api_env["workspace_key"],
            "run_id": "different-run",
            "retrieval_event_id": event_id,
            "output": "Invalid linkage.",
        },
    )
    assert response.status_code == 422


@pytest.mark.integration
def test_retrieval_metadata_requires_workspace_permission(api_env):
    retrieval = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )
    event_id = retrieval.json()["retrieval_event_id"]

    allowed = api_env["client"].get(
        f"/api/memory/retrievals/{event_id}",
        params={"workspace_key": api_env["workspace_key"]},
        headers=api_env["headers"],
    )
    assert allowed.status_code == 200
    assert allowed.json()["retrieval_event_id"] == event_id

    forbidden = api_env["client"].get(
        f"/api/memory/retrievals/{event_id}",
        params={"workspace_key": api_env["other_key"]},
        headers=api_env["headers"],
    )
    assert forbidden.status_code == 403


@pytest.mark.integration
def test_active_generation_endpoint(api_env):
    generation_id, _ = activate_verified_memory(api_env)

    response = api_env["client"].get(
        f"/api/memory/workspaces/{api_env['workspace_key']}/generations/active",
        headers=api_env["headers"],
    )

    assert response.status_code == 200
    assert response.json()["generation_id"] == generation_id
