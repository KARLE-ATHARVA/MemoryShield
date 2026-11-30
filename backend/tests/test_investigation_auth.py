"""Reviewer credentials are isolated from ordinary agent credentials."""

import json
from hashlib import sha256

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.api.investigations import authenticate_reviewer


def test_reviewer_registry_is_separate(monkeypatch):
    entry = {
        "agent_id": "reviewer",
        "token_sha256": sha256(b"reviewer-secret").hexdigest(),
        "workspace_keys": ["test-workspace"],
    }
    monkeypatch.setenv("MEMORYSHIELD_REVIEWER_CREDENTIALS_JSON", json.dumps([entry]))
    principal = authenticate_reviewer(
        HTTPAuthorizationCredentials(scheme="Bearer", credentials="reviewer-secret")
    )
    assert principal.agent_id == "reviewer"
    with pytest.raises(HTTPException) as exc:
        authenticate_reviewer(
            HTTPAuthorizationCredentials(scheme="Bearer", credentials="agent-secret")
        )
    assert exc.value.status_code == 401


def test_reviewer_auth_fails_closed_without_configuration(monkeypatch):
    monkeypatch.delenv("MEMORYSHIELD_REVIEWER_CREDENTIALS_JSON", raising=False)
    with pytest.raises(HTTPException) as exc:
        authenticate_reviewer(
            HTTPAuthorizationCredentials(scheme="Bearer", credentials="some-token")
        )
    assert exc.value.status_code == 503
