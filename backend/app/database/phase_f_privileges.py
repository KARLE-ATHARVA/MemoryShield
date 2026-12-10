"""Database privilege auditing for MemoryShield Phase F.

Checks the effective SQL privileges of the connected API principal.

This module does not provision roles, grant authority, execute recovery,
or activate memory. Passing the audit is necessary but not sufficient
for a secure application deployment.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

PROTECTED_TABLES = (
    "recovery_replay_fixtures",
    "recovery_replay_results",
    "recovery_replay_approvals",
    "recovery_replay_approval_revocations",
    "recovery_verification_runs",
    "recovery_reports",
)

API_FORBIDDEN_WRITES = (
    "recovery_replay_approvals",
    "recovery_replay_approval_revocations",
    "recovery_verification_runs",
    "recovery_reports",
)

API_FORBIDDEN_UPDATES = (
    "recovery_replay_fixtures",
    "recovery_replay_results",
)

API_FORBIDDEN_COLUMN_UPDATES = (
    ("memory_workspaces", "active_generation_id"),
    ("memory_generations", "state"),
)

PRIVILEGED_ROLES = (
    "memoryshield_reviewer",
    "memoryshield_verifier",
    "memoryshield_activator",
    "memoryshield_recovery_service",
)


@dataclass(frozen=True)
class PrivilegeCheck:
    safe: bool
    role: str
    reasons: tuple[str, ...]


class UnsafeDatabasePrincipalError(RuntimeError):
    """The connected database principal violates the Phase F policy."""


def inspect_api_privileges(
    session: Session,
    *,
    expected_role: str = "memoryshield_api",
) -> PrivilegeCheck:
    """Inspect actual PostgreSQL privileges of an API connection.

    The audit deliberately refuses:
    - PostgreSQL administrator privileges
    - Protected-table ownership and destructive permissions
    - Approval/verification evidence writes
    - Updates to immutable replay records
    - Direct activation-pointer and generation-state updates
    - Public schema object creation
    - Membership in privileged recovery roles

    It does not replace restricted-login adversarial SQL tests.
    """

    reasons: set[str] = set()

    row = (
        session.execute(
            text(
                """
            SELECT
                current_user AS role,
                session_user AS login_role,
                r.rolsuper AS is_superuser,
                r.rolcreaterole AS can_create_roles,
                r.rolcreatedb AS can_create_databases,
                r.rolbypassrls AS bypasses_rls,
                r.rolreplication AS can_replicate
            FROM pg_roles AS r
            WHERE r.rolname = current_user
            """
            )
        )
        .mappings()
        .one()
    )

    role = row["role"]

    if role != expected_role or row["login_role"] != expected_role:
        reasons.add("UNEXPECTED_DATABASE_ROLE")

    role_attributes = {
        "is_superuser": "DATABASE_SUPERUSER_FORBIDDEN",
        "can_create_roles": "CREATE_ROLE_FORBIDDEN",
        "can_create_databases": "CREATE_DATABASE_FORBIDDEN",
        "bypasses_rls": "BYPASS_RLS_FORBIDDEN",
        "can_replicate": "REPLICATION_FORBIDDEN",
    }

    for attribute, reason in role_attributes.items():
        if row[attribute]:
            reasons.add(reason)

    schema_create = session.execute(
        text(
            """
            SELECT has_schema_privilege(
                current_user,
                'public',
                'CREATE'
            )
            """
        )
    ).scalar_one()

    if schema_create:
        reasons.add("PUBLIC_SCHEMA_CREATE_FORBIDDEN")

    for table_name in PROTECTED_TABLES:
        permissions = (
            session.execute(
                text(
                    """
                SELECT
                    pg_has_role(
                        current_user,
                        c.relowner,
                        'USAGE'
                    ) AS inherits_owner_privileges,
                    has_table_privilege(
                        current_user,
                        c.oid,
                        'TRUNCATE'
                    ) AS can_truncate,
                    has_table_privilege(
                        current_user,
                        c.oid,
                        'TRIGGER'
                    ) AS can_create_trigger,
                    has_table_privilege(
                        current_user,
                        c.oid,
                        'DELETE'
                    ) AS can_delete
                FROM pg_class AS c
                JOIN pg_namespace AS n
                  ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relname = :table_name
                  AND c.relkind IN ('r', 'p')
                """
                ),
                {"table_name": table_name},
            )
            .mappings()
            .one_or_none()
        )

        if permissions is None:
            reasons.add(f"MISSING_PROTECTED_TABLE:{table_name}")
            continue

        if permissions["inherits_owner_privileges"]:
            reasons.add(f"TABLE_OWNER_ACCESS:{table_name}")

        if permissions["can_truncate"]:
            reasons.add(f"TRUNCATE_FORBIDDEN:{table_name}")

        if permissions["can_create_trigger"]:
            reasons.add(f"TRIGGER_PRIVILEGE_FORBIDDEN:{table_name}")

        if permissions["can_delete"]:
            reasons.add(f"DELETE_FORBIDDEN:{table_name}")

    for table_name in API_FORBIDDEN_WRITES:
        permissions = (
            session.execute(
                text(
                    """
                SELECT
                    has_table_privilege(
                        current_user,
                        to_regclass(:table_name),
                        'INSERT'
                    ) AS can_insert,
                    has_table_privilege(
                        current_user,
                        to_regclass(:table_name),
                        'UPDATE'
                    ) AS can_update
                """
                ),
                {"table_name": f"public.{table_name}"},
            )
            .mappings()
            .one()
        )

        if permissions["can_insert"]:
            reasons.add(f"INSERT_FORBIDDEN:{table_name}")

        if permissions["can_update"]:
            reasons.add(f"UPDATE_FORBIDDEN:{table_name}")

    for table_name in API_FORBIDDEN_UPDATES:
        can_update = session.execute(
            text(
                """
                SELECT has_table_privilege(
                    current_user,
                    to_regclass(:table_name),
                    'UPDATE'
                )
                """
            ),
            {"table_name": f"public.{table_name}"},
        ).scalar_one()

        if can_update:
            reasons.add(f"UPDATE_FORBIDDEN:{table_name}")

    for table_name, column_name in API_FORBIDDEN_COLUMN_UPDATES:
        can_update = session.execute(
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
        ).scalar_one()

        if can_update:
            reasons.add(
                f"PRIVILEGED_COLUMN_UPDATE_FORBIDDEN:{table_name}.{column_name}"
            )

    memberships = session.execute(
        text(
            """
            SELECT rolname
            FROM pg_roles
            WHERE rolname = ANY(:role_names)
              AND pg_has_role(current_user, oid, 'MEMBER')
            """
        ),
        {"role_names": list(PRIVILEGED_ROLES)},
    ).scalars()

    for privileged_role in memberships:
        reasons.add(f"PRIVILEGED_ROLE_MEMBERSHIP:{privileged_role}")

    return PrivilegeCheck(
        safe=not reasons,
        role=role,
        reasons=tuple(sorted(reasons)),
    )


def require_restricted_api_principal(
    session: Session,
    *,
    expected_role: str = "memoryshield_api",
) -> None:
    """Reject an API connection that violates the privilege policy."""

    result = inspect_api_privileges(
        session,
        expected_role=expected_role,
    )

    if not result.safe:
        raise UnsafeDatabasePrincipalError(
            "PHASE_F_DATABASE_PRIVILEGE_BOUNDARY_FAILED: " + ", ".join(result.reasons)
        )
