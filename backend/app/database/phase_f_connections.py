"""Dedicated PostgreSQL connections for privileged Phase F services.

This module does not provision roles or authorize recovery operations.

A connection is rejected unless PostgreSQL confirms the exact
expected role and that it lacks dangerous administrative attributes.

The caller must also enforce operation-specific table, schema,
function and role-membership privileges before enabling authority.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session

PhaseFService = Literal["reviewer", "verifier", "activator"]


@dataclass(frozen=True)
class PhaseFConnectionConfig:
    service: PhaseFService
    environment_variable: str
    expected_role: str


SERVICE_CONFIGS: dict[str, PhaseFConnectionConfig] = {
    "reviewer": PhaseFConnectionConfig(
        service="reviewer",
        environment_variable="PHASE_F_REVIEWER_DATABASE_URL",
        expected_role="memoryshield_reviewer",
    ),
    "verifier": PhaseFConnectionConfig(
        service="verifier",
        environment_variable="PHASE_F_VERIFIER_DATABASE_URL",
        expected_role="memoryshield_verifier",
    ),
    "activator": PhaseFConnectionConfig(
        service="activator",
        environment_variable="PHASE_F_ACTIVATOR_DATABASE_URL",
        expected_role="memoryshield_activator",
    ),
}


class PhaseFConnectionError(RuntimeError):
    """Required privileged PostgreSQL identity is unavailable or unsafe."""


_AGENT_ROLE = re.compile(r"memoryshield_agent_[a-z0-9_]{1,50}$")


def load_agent_connection_url(agent_id: str) -> tuple[str, str]:
    """Resolve a trusted principal to its dedicated PostgreSQL login.

    The registry is server configuration, never request data.  Its JSON shape is
    ``[{"agent_id": ..., "role_name": ..., "database_url": ...}]``.  An
    ordinary API process may use only the URL selected for its authenticated
    principal; there is deliberately no DATABASE_URL fallback.
    """
    raw = os.environ.get("MEMORYSHIELD_AGENT_DATABASE_URLS_JSON")
    if not raw:
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_MAPPING_MISSING")
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_MAPPING_INVALID") from exc
    if not isinstance(entries, list):
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_MAPPING_INVALID")
    matches = [
        item
        for item in entries
        if isinstance(item, dict) and item.get("agent_id") == agent_id
    ]
    if len(matches) != 1 or set(matches[0]) != {
        "agent_id",
        "role_name",
        "database_url",
    }:
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_MAPPING_INVALID")
    role, url = matches[0]["role_name"], matches[0]["database_url"]
    if (
        not isinstance(role, str)
        or _AGENT_ROLE.fullmatch(role) is None
        or not isinstance(url, str)
    ):
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_MAPPING_INVALID")
    try:
        parsed = make_url(url)
    except (TypeError, ValueError) as exc:
        raise PhaseFConnectionError("PHASE_F_INVALID_AGENT_DATABASE_URL") from exc
    if parsed.username != role or not parsed.database:
        raise PhaseFConnectionError("PHASE_F_AGENT_DATABASE_ROLE_MISMATCH")
    if os.environ.get("ENVIRONMENT") == "test" and (
        parsed.database != "memoryshield_test" or parsed.port != 5434
    ):
        raise PhaseFConnectionError("PHASE_F_UNSAFE_TEST_DATABASE")
    return role, url


@contextmanager
def agent_session(agent_id: str) -> Iterator[Session]:
    """Request-scoped, independently authenticated agent connection."""
    expected_role, url = load_agent_connection_url(agent_id)
    engine = create_engine(url, pool_pre_ping=True, pool_size=1, max_overflow=0)
    try:
        with Session(bind=engine) as session:
            validate_privileged_connection(session, expected_role=expected_role)
            yield session
    finally:
        engine.dispose()


def load_connection_url(
    service: PhaseFService,
) -> str:
    """Read the separately provisioned connection URL."""

    config = SERVICE_CONFIGS.get(service)

    if config is None:
        raise PhaseFConnectionError("PHASE_F_UNKNOWN_SERVICE")

    value = os.environ.get(config.environment_variable)

    if not value:
        raise PhaseFConnectionError("PHASE_F_PRIVILEGED_DATABASE_NOT_CONFIGURED")

    try:
        parsed = make_url(value)
    except (TypeError, ValueError) as exc:
        raise PhaseFConnectionError("PHASE_F_INVALID_DATABASE_URL") from exc

    if not parsed.database or not parsed.username:
        raise PhaseFConnectionError("PHASE_F_INCOMPLETE_DATABASE_URL")

    if parsed.username != config.expected_role:
        raise PhaseFConnectionError("PHASE_F_UNEXPECTED_CONFIGURED_ROLE")

    if parsed.database != "memoryshield_test" and (
        os.environ.get("ENVIRONMENT") == "test"
    ):
        raise PhaseFConnectionError("PHASE_F_UNSAFE_TEST_DATABASE")

    if os.environ.get("ENVIRONMENT") == "test" and parsed.port != 5434:
        raise PhaseFConnectionError("PHASE_F_UNSAFE_TEST_DATABASE_PORT")

    return value


def validate_privileged_connection(
    session: Session,
    *,
    expected_role: str,
) -> None:
    """Reject an unsafe or incorrectly authenticated PostgreSQL role."""

    row = (
        session.execute(
            text(
                """
            SELECT
                current_user AS actual_role,
                session_user AS login_role,
                r.rolsuper AS is_superuser,
                r.rolcreaterole AS can_create_roles,
                r.rolcreatedb AS can_create_databases,
                r.rolreplication AS can_replicate,
                r.rolbypassrls AS bypasses_rls
            FROM pg_roles AS r
            WHERE r.rolname = current_user
            """
            )
        )
        .mappings()
        .one_or_none()
    )

    if row is None:
        raise PhaseFConnectionError("PHASE_F_ROLE_INSPECTION_FAILED")

    if row["actual_role"] != expected_role or row["login_role"] != expected_role:
        raise PhaseFConnectionError("PHASE_F_DATABASE_ROLE_MISMATCH")

    forbidden = (
        "is_superuser",
        "can_create_roles",
        "can_create_databases",
        "can_replicate",
        "bypasses_rls",
    )

    if any(row[field] for field in forbidden):
        raise PhaseFConnectionError("PHASE_F_PRIVILEGED_ROLE_UNSAFE")

    # Role validation is only an initial identity check.
    # It does not prove the user cannot SET ROLE or modify
    # protected objects through direct or inherited grants.


@contextmanager
def privileged_session(
    service: PhaseFService,
) -> Iterator[Session]:
    """Open a session using an independently configured database login.

    Engines are scoped to this invocation to avoid keeping privileged
    connection pools alive inside the ordinary application process.

    In production, run privileged services in separately deployed
    processes with independent secret access.
    """

    config = SERVICE_CONFIGS.get(service)

    if config is None:
        raise PhaseFConnectionError("PHASE_F_UNKNOWN_SERVICE")

    url = load_connection_url(service)

    engine: Engine = create_engine(
        url,
        pool_pre_ping=True,
    )

    try:
        with Session(bind=engine) as session:
            validate_privileged_connection(
                session,
                expected_role=config.expected_role,
            )

            yield session

    finally:
        engine.dispose()
