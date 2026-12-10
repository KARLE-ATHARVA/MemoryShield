"""Phase F: workspace-scoped RLS for claims and sources.

Revision ID: a865129de901
Revises: 686beafd16ba

Introduces read-only workspace RLS policies for two operational
memory tables.

No table privileges are granted by this migration.
No API connection configuration is changed.
Recovery verification and activation remain disabled.
"""

from __future__ import annotations

from alembic import op

revision = "a865129de901"
down_revision = "686beafd16ba"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Restrict claims and sources to authorized database identities."""

    # Restricted roles with table SELECT permission must also have
    # an authorized workspace mapping.
    #
    # The mapping table has its own RLS policy, limiting visible
    # mappings to the effective PostgreSQL identity.
    #
    # Never trust an arbitrary client-provided workspace setting.

    op.execute(
        """
        ALTER TABLE public.claims
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        CREATE POLICY phase_f_claims_workspace_select
        ON public.claims
        FOR SELECT
        TO PUBLIC
        USING (
            EXISTS (
                SELECT 1
                FROM public.memory_agent_workspace_grants AS grants
                WHERE grants.workspace_id = claims.workspace_id
                  AND grants.role_name = CURRENT_USER
            )
        )
        """
    )

    op.execute(
        """
        ALTER TABLE public.sources
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        CREATE POLICY phase_f_sources_workspace_select
        ON public.sources
        FOR SELECT
        TO PUBLIC
        USING (
            workspace_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.memory_agent_workspace_grants AS grants
                WHERE grants.workspace_id = sources.workspace_id
                  AND grants.role_name = CURRENT_USER
            )
        )
        """
    )


def downgrade() -> None:
    """Remove Phase F operational memory RLS policies."""

    op.execute(
        """
        DROP POLICY IF EXISTS phase_f_sources_workspace_select
        ON public.sources
        """
    )

    op.execute(
        """
        ALTER TABLE public.sources
        DISABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        DROP POLICY IF EXISTS phase_f_claims_workspace_select
        ON public.claims
        """
    )

    op.execute(
        """
        ALTER TABLE public.claims
        DISABLE ROW LEVEL SECURITY
        """
    )
