"""Tests for Phase F dedicated database connection guards."""

from __future__ import annotations

import pytest

from app.database.phase_f_connections import (
    PhaseFConnectionError,
    load_agent_connection_url,
    load_connection_url,
    validate_privileged_connection,
)


def test_agent_mapping_resolves_only_authenticated_agent(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv(
        "MEMORYSHIELD_AGENT_DATABASE_URLS_JSON",
        '[{"agent_id":"agent_a","role_name":"memoryshield_agent_agent_a","database_url":"postgresql://memoryshield_agent_agent_a:secret@localhost:5434/memoryshield_test"}]',
    )
    assert load_agent_connection_url("agent_a")[0] == "memoryshield_agent_agent_a"
    with pytest.raises(PhaseFConnectionError, match="MAPPING_INVALID"):
        load_agent_connection_url("agent_b")


def test_agent_mapping_never_falls_back_to_database_url(monkeypatch):
    monkeypatch.delenv("MEMORYSHIELD_AGENT_DATABASE_URLS_JSON", raising=False)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://memoryshield:secret@localhost:5434/memoryshield_test",
    )
    with pytest.raises(PhaseFConnectionError, match="MAPPING_MISSING"):
        load_agent_connection_url("agent_a")


class FakeResult:
    def __init__(self, row):
        self.row = row

    def mappings(self):
        return self

    def one_or_none(self):
        return self.row


class FakeSession:
    def __init__(self, row):
        self.row = row

    def execute(self, statement):
        assert "pg_roles" in str(statement)
        return FakeResult(self.row)


def safe_role(role="memoryshield_verifier"):
    return {
        "actual_role": role,
        "login_role": role,
        "is_superuser": False,
        "can_create_roles": False,
        "can_create_databases": False,
        "can_replicate": False,
        "bypasses_rls": False,
    }


def test_missing_privileged_url_fails_closed(monkeypatch):
    monkeypatch.delenv(
        "PHASE_F_VERIFIER_DATABASE_URL",
        raising=False,
    )

    with pytest.raises(
        PhaseFConnectionError,
        match="NOT_CONFIGURED",
    ):
        load_connection_url("verifier")


def test_unknown_service_fails_closed():
    with pytest.raises(
        PhaseFConnectionError,
        match="UNKNOWN_SERVICE",
    ):
        load_connection_url("unknown")


def test_superuser_url_rejected(monkeypatch):
    monkeypatch.setenv(
        "PHASE_F_VERIFIER_DATABASE_URL",
        "postgresql://memoryshield:placeholder@localhost:5434/memoryshield_test",
    )

    with pytest.raises(
        PhaseFConnectionError,
        match="UNEXPECTED_CONFIGURED_ROLE",
    ):
        load_connection_url("verifier")


def test_wrong_test_database_rejected(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv(
        "PHASE_F_VERIFIER_DATABASE_URL",
        "postgresql://memoryshield_verifier:placeholder@localhost:5434/memoryshield",
    )

    with pytest.raises(
        PhaseFConnectionError,
        match="UNSAFE_TEST_DATABASE",
    ):
        load_connection_url("verifier")


def test_wrong_test_port_rejected(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv(
        "PHASE_F_VERIFIER_DATABASE_URL",
        "postgresql://memoryshield_verifier:placeholder@localhost:5432/"
        "memoryshield_test",
    )

    with pytest.raises(
        PhaseFConnectionError,
        match="UNSAFE_TEST_DATABASE_PORT",
    ):
        load_connection_url("verifier")


def test_correctly_configured_url_is_accepted(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    url = (
        "postgresql://memoryshield_verifier:placeholder@localhost:5434/"
        "memoryshield_test"
    )
    monkeypatch.setenv("PHASE_F_VERIFIER_DATABASE_URL", url)

    assert load_connection_url("verifier") == url


def test_restricted_role_attributes_pass_initial_guard():
    validate_privileged_connection(
        FakeSession(safe_role()),
        expected_role="memoryshield_verifier",
    )


def test_superuser_role_rejected():
    role = {
        **safe_role(),
        "is_superuser": True,
    }

    with pytest.raises(
        PhaseFConnectionError,
        match="ROLE_UNSAFE",
    ):
        validate_privileged_connection(
            FakeSession(role),
            expected_role="memoryshield_verifier",
        )


def test_wrong_authenticated_role_rejected():
    with pytest.raises(
        PhaseFConnectionError,
        match="ROLE_MISMATCH",
    ):
        validate_privileged_connection(
            FakeSession(safe_role("memoryshield_api")),
            expected_role="memoryshield_verifier",
        )


def test_set_role_impersonation_rejected():
    role = {
        **safe_role(),
        "login_role": "memoryshield_api",
    }

    with pytest.raises(
        PhaseFConnectionError,
        match="ROLE_MISMATCH",
    ):
        validate_privileged_connection(
            FakeSession(role),
            expected_role="memoryshield_verifier",
        )


@pytest.mark.parametrize(
    "attribute",
    [
        "can_create_roles",
        "can_create_databases",
        "can_replicate",
        "bypasses_rls",
    ],
)
def test_administrative_attributes_rejected(attribute):
    role = {
        **safe_role(),
        attribute: True,
    }

    with pytest.raises(
        PhaseFConnectionError,
        match="ROLE_UNSAFE",
    ):
        validate_privileged_connection(
            FakeSession(role),
            expected_role="memoryshield_verifier",
        )
