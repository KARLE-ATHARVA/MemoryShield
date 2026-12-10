"""Least-privilege database contract for MemoryShield agent APIs.

Defines the minimum operational privileges required by the existing
authenticated agent endpoints.

This policy does not grant privileges or establish tenant isolation.
Actual PostgreSQL grants require an independent workspace boundary.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

AGENT_READ_TABLES = (
    "memory_workspaces",
    "memory_generations",
    "generation_claim_versions",
    "claims",
    "claim_versions",
    "sources",
    "retrieval_events",
    "agent_decisions",
)

AGENT_INSERT_TABLES = (
    "retrieval_events",
    "agent_decisions",
    "dependency_edges",
)

PROTECTED_RECOVERY_TABLES = (
    "recovery_replay_approvals",
    "recovery_replay_approval_revocations",
    "recovery_verification_runs",
    "recovery_reports",
)

FORBIDDEN_UPDATE_COLUMNS = (
    ("memory_workspaces", "active_generation_id"),
    ("memory_generations", "state"),
    ("recovery_jobs", "status"),
)


@dataclass(frozen=True)
class AgentPrivilegeReport:
    role: str
    operational_access_complete: bool
    protected_boundary_intact: bool
    missing_permissions: tuple[str, ...]
    forbidden_permissions: tuple[str, ...]


def inspect_agent_privilege_contract(
    session: Session,
    *,
    expected_role: str = "memoryshield_api",
) -> AgentPrivilegeReport:
    """Check the privilege contract for the actual PostgreSQL login."""

    current_role = session.scalar(text("SELECT current_user"))
    missing: set[str] = set()
    forbidden: set[str] = set()

    if current_role != expected_role:
        forbidden.add("UNEXPECTED_DATABASE_ROLE")

    for table_name in AGENT_READ_TABLES:
        permitted = session.scalar(
            text(
                """
                SELECT has_table_privilege(
                    current_user,
                    to_regclass(:table_name),
                    'SELECT'
                )
                """
            ),
            {"table_name": f"public.{table_name}"},
        )

        if permitted is not True:
            missing.add(f"SELECT_REQUIRED:{table_name}")

    for table_name in AGENT_INSERT_TABLES:
        permitted = session.scalar(
            text(
                """
                SELECT has_table_privilege(
                    current_user,
                    to_regclass(:table_name),
                    'INSERT'
                )
                """
            ),
            {"table_name": f"public.{table_name}"},
        )

        if permitted is not True:
            missing.add(f"INSERT_REQUIRED:{table_name}")

    for table_name in PROTECTED_RECOVERY_TABLES:
        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            permitted = session.scalar(
                text(
                    """
                    SELECT has_table_privilege(
                        current_user,
                        to_regclass(:table_name),
                        :privilege
                    )
                    """
                ),
                {
                    "table_name": f"public.{table_name}",
                    "privilege": privilege,
                },
            )

            if permitted:
                forbidden.add(f"PROTECTED_WRITE:{table_name}:{privilege}")

    for table_name, column_name in FORBIDDEN_UPDATE_COLUMNS:
        permitted = session.scalar(
            text(
                """
                SELECT has_column_privilege(
                    current_user,
                    to_regclass(:table_name),
                    :column_name,
                    'UPDATE'
                )
                """
            ),
            {
                "table_name": f"public.{table_name}",
                "column_name": column_name,
            },
        )

        if permitted:
            forbidden.add(f"PROTECTED_COLUMN_UPDATE:{table_name}.{column_name}")

    return AgentPrivilegeReport(
        role=current_role,
        operational_access_complete=not missing,
        protected_boundary_intact=not forbidden,
        missing_permissions=tuple(sorted(missing)),
        forbidden_permissions=tuple(sorted(forbidden)),
    )
