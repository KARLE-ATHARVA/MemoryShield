"""B2.5.2 agent authentication and workspace authorization tests."""

import json
from hashlib import sha256

import pytest

from app.memory.agent_auth import (
    AgentAuthenticationError,
    AgentAuthorizationError,
    AgentConfigurationError,
    AgentCredentialRegistry,
)


def make_registry(monkeypatch, entries=None):
    if entries is None:
        entries = [
            {
                "agent_id": "procurepilot",
                "token_sha256": sha256(b"test-token-one").hexdigest(),
                "workspace_keys": [
                    "procurepilot-demo",
                    "procurepilot-sandbox",
                ],
            }
        ]

    monkeypatch.setenv(
        AgentCredentialRegistry.ENV_NAME,
        json.dumps(entries),
    )

    return AgentCredentialRegistry.from_environment()


def test_valid_token_authenticates_agent(monkeypatch):
    registry = make_registry(monkeypatch)

    principal = registry.authenticate("test-token-one")

    assert principal.agent_id == "procurepilot"
    assert principal.workspace_keys == frozenset(
        {"procurepilot-demo", "procurepilot-sandbox"}
    )


def test_invalid_token_is_rejected(monkeypatch):
    registry = make_registry(monkeypatch)

    with pytest.raises(AgentAuthenticationError):
        registry.authenticate("incorrect-token")


def test_empty_token_is_rejected(monkeypatch):
    registry = make_registry(monkeypatch)

    with pytest.raises(AgentAuthenticationError):
        registry.authenticate("")


def test_oversized_token_is_rejected(monkeypatch):
    registry = make_registry(monkeypatch)

    with pytest.raises(AgentAuthenticationError):
        registry.authenticate("x" * 513)


def test_agent_can_access_authorized_workspace(monkeypatch):
    registry = make_registry(monkeypatch)

    principal, workspace_key = registry.authenticate_for_workspace(
        "test-token-one",
        "procurepilot-demo",
    )

    assert principal.agent_id == "procurepilot"
    assert workspace_key == "procurepilot-demo"


def test_agent_cannot_access_another_workspace(monkeypatch):
    registry = make_registry(monkeypatch)

    with pytest.raises(AgentAuthorizationError):
        registry.authenticate_for_workspace(
            "test-token-one",
            "another-agent-workspace",
        )


def test_missing_registry_configuration_is_rejected(monkeypatch):
    monkeypatch.delenv(
        AgentCredentialRegistry.ENV_NAME,
        raising=False,
    )

    with pytest.raises(AgentConfigurationError):
        AgentCredentialRegistry.from_environment()


def test_malformed_json_configuration_is_rejected(monkeypatch):
    monkeypatch.setenv(
        AgentCredentialRegistry.ENV_NAME,
        "{not-valid-json",
    )

    with pytest.raises(AgentConfigurationError):
        AgentCredentialRegistry.from_environment()


def test_duplicate_agent_ids_are_rejected(monkeypatch):
    entries = [
        {
            "agent_id": "same-agent",
            "token_sha256": sha256(b"token-a").hexdigest(),
            "workspace_keys": ["workspace-a"],
        },
        {
            "agent_id": "same-agent",
            "token_sha256": sha256(b"token-b").hexdigest(),
            "workspace_keys": ["workspace-b"],
        },
    ]

    with pytest.raises(AgentConfigurationError):
        make_registry(monkeypatch, entries)


def test_duplicate_credentials_are_rejected(monkeypatch):
    digest = sha256(b"shared-token").hexdigest()

    entries = [
        {
            "agent_id": "agent-a",
            "token_sha256": digest,
            "workspace_keys": ["workspace-a"],
        },
        {
            "agent_id": "agent-b",
            "token_sha256": digest,
            "workspace_keys": ["workspace-b"],
        },
    ]

    with pytest.raises(AgentConfigurationError):
        make_registry(monkeypatch, entries)


def test_invalid_fingerprint_is_rejected(monkeypatch):
    entries = [
        {
            "agent_id": "agent-a",
            "token_sha256": "not-a-sha256",
            "workspace_keys": ["workspace-a"],
        }
    ]

    with pytest.raises(AgentConfigurationError):
        make_registry(monkeypatch, entries)


def test_empty_workspace_permissions_are_rejected(monkeypatch):
    entries = [
        {
            "agent_id": "agent-a",
            "token_sha256": sha256(b"token-a").hexdigest(),
            "workspace_keys": [],
        }
    ]

    with pytest.raises(AgentConfigurationError):
        make_registry(monkeypatch, entries)


def test_two_agents_have_independent_permissions(monkeypatch):
    entries = [
        {
            "agent_id": "agent-a",
            "token_sha256": sha256(b"token-a").hexdigest(),
            "workspace_keys": ["workspace-a"],
        },
        {
            "agent_id": "agent-b",
            "token_sha256": sha256(b"token-b").hexdigest(),
            "workspace_keys": ["workspace-b"],
        },
    ]

    registry = make_registry(monkeypatch, entries)

    principal_a = registry.authenticate("token-a")
    principal_b = registry.authenticate("token-b")

    assert principal_a.agent_id == "agent-a"
    assert principal_b.agent_id == "agent-b"

    assert registry.require_workspace(principal_a, "workspace-a") == "workspace-a"

    with pytest.raises(AgentAuthorizationError):
        registry.require_workspace(principal_a, "workspace-b")

    assert registry.require_workspace(principal_b, "workspace-b") == "workspace-b"


def test_unknown_configuration_fields_are_rejected(monkeypatch):
    entries = [
        {
            "agent_id": "agent-a",
            "token_sha256": sha256(b"token-a").hexdigest(),
            "workspace_keys": ["workspace-a"],
            "role": "reviewer",
        }
    ]

    with pytest.raises(AgentConfigurationError):
        make_registry(monkeypatch, entries)
