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

from app.api.memory import get_agent_db, get_db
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

    # The production memory routes require an independently authenticated
    # restricted login. This fixture substitutes only its transaction-scoped
    # isolated test session; production code has no administrative fallback.
    app.dependency_overrides[get_agent_db] = override_db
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


# B2.6.1 — End-to-end forensic evidence chain


@pytest.mark.integration
def test_complete_source_to_agent_decision_chain(api_env):
    """A decision must link to the exact source and version returned."""
    from app.database.models import AgentDecision, ClaimVersion, RetrievalEvent

    generation_id, version_id = activate_verified_memory(api_env)
    client = api_env["client"]
    headers = api_env["headers"]
    workspace_key = api_env["workspace_key"]

    retrieval_response = client.post(
        "/api/memory/retrieve",
        headers=headers,
        json=retrieve_payload(workspace_key),
    )

    assert retrieval_response.status_code == 200, retrieval_response.text
    result = retrieval_response.json()

    assert result["generation_id"] == generation_id
    assert len(result["memories"]) == 1
    assert result["memories"][0]["version_id"] == version_id
    assert result["memories"][0]["value"] == "123456"

    event_id = result["retrieval_event_id"]

    decision_response = client.post(
        "/api/memory/decisions",
        headers=headers,
        json={
            "workspace_key": workspace_key,
            "run_id": "api-agent-run-001",
            "retrieval_event_id": event_id,
            "output": "Use verified supplier account 123456.",
        },
    )

    assert decision_response.status_code == 201, decision_response.text
    decision_id = decision_response.json()["decision_id"]

    with Session(
        bind=api_env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        event = session.get(RetrievalEvent, event_id)
        decision = session.get(AgentDecision, decision_id)
        version = session.get(ClaimVersion, version_id)

        assert event is not None
        assert decision is not None
        assert version is not None

        assert event.generation_id == generation_id
        assert event.retrieved_version_ids == [version_id]
        assert decision.retrieval_event_id == event.id
        assert decision.run_id == event.run_id
        assert version.value == "123456"

        source = session.get(Source, version.source_id)
        assert source is not None
        assert source.trust_status == "verified"

        from app.database.models import Claim

        claim = session.get(Claim, version.claim_id)
        assert claim is not None
        assert claim.workspace_id == event.workspace_id


@pytest.mark.integration
def test_unauthorized_agent_cannot_record_decision(api_env):
    """A missing credential must not create a decision."""
    client = api_env["client"]
    workspace_key = api_env["workspace_key"]

    retrieval = client.post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(workspace_key),
    )

    assert retrieval.status_code == 200
    event_id = retrieval.json()["retrieval_event_id"]

    unauthorized = client.post(
        "/api/memory/decisions",
        json={
            "workspace_key": workspace_key,
            "run_id": "api-agent-run-001",
            "retrieval_event_id": event_id,
            "output": "Unauthorized decision",
        },
    )

    assert unauthorized.status_code == 401


@pytest.mark.integration
def test_nonactive_evidence_never_reaches_agent(api_env):
    """A claim appended after activation stays invisible."""
    _, active_version_id = activate_verified_memory(api_env)

    with Session(
        bind=api_env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.resolve_workspace(api_env["workspace_key"])

        active_version = session.get(
            __import__("app.database.models", fromlist=["ClaimVersion"]).ClaimVersion,
            active_version_id,
        )

        malicious_version = gateway.append_claim_version(
            ctx,
            "supplier.acme",
            "bank_account",
            "999999",
            active_version.source_id,
        )
        malicious_id = malicious_version.id
        session.commit()

    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text

    returned_ids = {memory["version_id"] for memory in response.json()["memories"]}

    assert active_version_id in returned_ids
    assert malicious_id not in returned_ids
    assert all(memory["value"] != "999999" for memory in response.json()["memories"])


@pytest.mark.integration
def test_retrieval_metadata_isolated_by_workspace(api_env):
    """A different workspace cannot inspect stored retrieval evidence."""
    client = api_env["client"]
    headers = api_env["headers"]

    response = client.post(
        "/api/memory/retrieve",
        headers=headers,
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200
    event_id = response.json()["retrieval_event_id"]

    forbidden = client.get(
        f"/api/memory/retrievals/{event_id}",
        headers=headers,
        params={"workspace_key": api_env["other_key"]},
    )

    assert forbidden.status_code == 403


# B2.6.2 — Workspace and authorization security


@pytest.mark.integration
def test_other_workspace_active_generation_denied(api_env):
    """An agent cannot inspect another workspace's generation."""
    response = api_env["client"].get(
        (f"/api/memory/workspaces/{api_env['other_key']}/generations/active"),
        headers=api_env["headers"],
    )

    assert response.status_code == 403


@pytest.mark.integration
def test_cross_workspace_decision_submission_denied(api_env):
    """An agent cannot use its own event to write into another workspace."""
    client = api_env["client"]

    retrieval = client.post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert retrieval.status_code == 200, retrieval.text
    event_id = retrieval.json()["retrieval_event_id"]

    response = client.post(
        "/api/memory/decisions",
        headers=api_env["headers"],
        json={
            "workspace_key": api_env["other_key"],
            "run_id": "api-agent-run-001",
            "retrieval_event_id": event_id,
            "output": "Unauthorized cross-workspace decision",
        },
    )

    assert response.status_code == 403


@pytest.mark.integration
def test_retrieval_metadata_requires_authentication(api_env):
    """Retrieval evidence is unavailable without a credential."""
    client = api_env["client"]

    retrieval = client.post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert retrieval.status_code == 200, retrieval.text
    event_id = retrieval.json()["retrieval_event_id"]

    response = client.get(
        f"/api/memory/retrievals/{event_id}",
        params={
            "workspace_key": api_env["workspace_key"],
        },
    )

    assert response.status_code == 401


@pytest.mark.integration
def test_nonexistent_retrieval_metadata_not_found(api_env):
    """An authorized workspace cannot retrieve nonexistent evidence."""
    response = api_env["client"].get(
        "/api/memory/retrievals/nonexistent-event",
        headers=api_env["headers"],
        params={
            "workspace_key": api_env["workspace_key"],
        },
    )

    assert response.status_code == 404


# B2.6.3 — Generation switching and contamination isolation


@pytest.mark.integration
def test_candidate_generation_does_not_change_active_memory(api_env):
    """Creating a candidate must not change agent-visible memory."""
    from app.database.models import ClaimVersion

    active_generation_id, active_version_id = activate_verified_memory(api_env)

    with Session(
        bind=api_env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.resolve_workspace(api_env["workspace_key"])

        original = session.get(ClaimVersion, active_version_id)
        assert original is not None

        candidate_version = gateway.append_claim_version(
            ctx,
            "supplier.acme",
            "bank_account",
            "999999",
            original.source_id,
        )

        candidate = gateway.create_candidate_generation(ctx, [candidate_version.id])

        candidate_id = candidate.id
        candidate_version_id = candidate_version.id
        session.commit()

    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text

    body = response.json()

    assert body["generation_id"] == active_generation_id
    assert body["generation_id"] != candidate_id
    assert [item["version_id"] for item in body["memories"]] == [active_version_id]
    assert candidate_version_id not in [item["version_id"] for item in body["memories"]]
    assert body["memories"][0]["value"] == "123456"


@pytest.mark.integration
def test_generation_switch_updates_active_memory(api_env):
    """An activated replacement changes agent-visible memory."""
    from app.database.models import (
        ClaimVersion,
        MemoryGeneration,
        MemoryWorkspace,
    )

    original_generation_id, original_version_id = activate_verified_memory(api_env)

    with Session(
        bind=api_env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.resolve_workspace(api_env["workspace_key"])

        original = session.get(ClaimVersion, original_version_id)
        assert original is not None

        replacement = gateway.append_claim_version(
            ctx,
            "supplier.acme",
            "bank_account",
            "999999",
            original.source_id,
        )

        new_generation = gateway.create_candidate_generation(ctx, [replacement.id])

        new_generation_id = new_generation.id
        replacement_id = replacement.id

        gateway.activate_generation(
            ctx,
            new_generation_id,
            source_trust=TrustLevel.VERIFIED,
        )

        session.commit()

        previous = session.get(MemoryGeneration, original_generation_id)
        workspace = session.get(MemoryWorkspace, ctx.workspace_id)

        assert previous.state == "retired"
        assert workspace.active_generation_id == new_generation_id

    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text

    body = response.json()

    assert body["generation_id"] == new_generation_id
    assert [item["version_id"] for item in body["memories"]] == [replacement_id]
    assert body["memories"][0]["value"] == "999999"
    assert original_version_id not in [item["version_id"] for item in body["memories"]]


@pytest.mark.integration
def test_stale_candidate_cannot_replace_new_generation(api_env):
    """An outdated candidate must not overwrite active memory."""
    from app.database.models import ClaimVersion
    from app.memory.gateway import StaleWorkspaceError

    _, original_version_id = activate_verified_memory(api_env)

    with Session(
        bind=api_env["connection"],
        join_transaction_mode="create_savepoint",
    ) as session:
        gateway = MemoryGateway(session)
        ctx = gateway.resolve_workspace(api_env["workspace_key"])

        original = session.get(ClaimVersion, original_version_id)
        assert original is not None

        replacement = gateway.append_claim_version(
            ctx,
            "supplier.acme",
            "bank_account",
            "777777",
            original.source_id,
        )

        first_candidate = gateway.create_candidate_generation(ctx, [replacement.id])

        stale_candidate = gateway.create_candidate_generation(
            ctx, [original_version_id]
        )

        first_candidate_id = first_candidate.id
        stale_candidate_id = stale_candidate.id
        replacement_id = replacement.id

        gateway.activate_generation(
            ctx,
            first_candidate_id,
            source_trust=TrustLevel.VERIFIED,
        )

        session.commit()

        with pytest.raises(StaleWorkspaceError):
            gateway.activate_generation(
                ctx,
                stale_candidate_id,
                source_trust=TrustLevel.VERIFIED,
            )

        session.rollback()

    response = api_env["client"].post(
        "/api/memory/retrieve",
        headers=api_env["headers"],
        json=retrieve_payload(api_env["workspace_key"]),
    )

    assert response.status_code == 200, response.text

    body = response.json()

    assert body["generation_id"] == first_candidate_id
    assert [item["version_id"] for item in body["memories"]] == [replacement_id]
    assert body["memories"][0]["value"] == "777777"
