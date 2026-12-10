"""Phase F: RLS for remaining core operational memory tables.

Revision ID: f5c6j0000001
Revises: f5c6h0000001

Enforces workspace-scoped access to workspaces, generations,
generation memberships, and dependency edges.

No table privileges are granted.
No recovery activation permissions are introduced.
"""

from __future__ import annotations

from alembic import op

revision = "f5c6j0000001"
down_revision = "f5c6h0000001"
branch_labels = None
depends_on = None

TABLES = (
    "memory_workspaces",
    "memory_generations",
    "generation_claim_versions",
    "dependency_edges",
)

POLICIES = (
    (
        "memory_workspaces",
        "phase_f_workspaces_select",
        "id",
    ),
    (
        "memory_generations",
        "phase_f_generations_select",
        "workspace_id",
    ),
    (
        "generation_claim_versions",
        "phase_f_generation_memberships_select",
        "workspace_id",
    ),
    (
        "dependency_edges",
        "phase_f_dependency_edges_select",
        "workspace_id",
    ),
)


def upgrade() -> None:
    """Restrict operational records by PostgreSQL role membership."""

    for table in TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")

    for table, policy, workspace_column in POLICIES:
        op.execute(
            f"""
            CREATE POLICY {policy}
            ON public.{table}
            FOR SELECT
            TO PUBLIC
            USING (
                EXISTS (
                    SELECT 1
                    FROM public.memory_agent_workspace_grants AS g
                    WHERE g.workspace_id = {table}.{workspace_column}
                      AND g.role_name = CURRENT_USER
                )
            )
            """
        )

    # Dependency edges are append-only provenance records.
    # A restricted identity may append edges only to a
    # workspace associated with its PostgreSQL role.
    op.execute(
        """
        CREATE POLICY phase_f_dependency_edges_insert
        ON public.dependency_edges
        FOR INSERT
        TO PUBLIC
        WITH CHECK (
            EXISTS (
                SELECT 1
                FROM public.memory_agent_workspace_grants AS g
                WHERE g.workspace_id = dependency_edges.workspace_id
                  AND g.role_name = CURRENT_USER
            )
        )
        """
    )


def downgrade() -> None:
    """Remove only the policies introduced by this revision."""

    op.execute(
        """
        DROP POLICY IF EXISTS phase_f_dependency_edges_insert
        ON public.dependency_edges
        """
    )

    for table, policy, _ in reversed(POLICIES):
        op.execute(f"DROP POLICY IF EXISTS {policy} ON public.{table}")

    for table in reversed(TABLES):
        op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
