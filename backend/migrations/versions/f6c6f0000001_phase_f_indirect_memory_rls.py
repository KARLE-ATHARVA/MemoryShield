"""Phase F: workspace RLS for indirectly owned memory records.

Revision ID: f6c6f0000001
Revises: a865129de901

Adds workspace-scoped SELECT policies to claim_versions,
retrieval_events and agent_decisions.

Does not grant table access or activate recovery.
"""

from __future__ import annotations

from alembic import op

revision = "f6c6f0000001"
down_revision = "a865129de901"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A claim version belongs to the workspace of its parent claim.
    op.execute(
        """
        ALTER TABLE public.claim_versions
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        CREATE POLICY phase_f_claim_versions_workspace_select
        ON public.claim_versions
        FOR SELECT
        TO PUBLIC
        USING (
            EXISTS (
                SELECT 1
                FROM public.claims AS c
                WHERE c.id = claim_versions.claim_id
                  AND EXISTS (
                      SELECT 1
                      FROM public.memory_agent_workspace_grants AS g
                      WHERE g.workspace_id = c.workspace_id
                        AND g.role_name = CURRENT_USER
                  )
            )
        )
        """
    )

    # Retrieval events carry an explicit workspace_id.
    op.execute(
        """
        ALTER TABLE public.retrieval_events
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        CREATE POLICY phase_f_retrieval_events_workspace_select
        ON public.retrieval_events
        FOR SELECT
        TO PUBLIC
        USING (
            EXISTS (
                SELECT 1
                FROM public.memory_agent_workspace_grants AS g
                WHERE g.workspace_id = retrieval_events.workspace_id
                  AND g.role_name = CURRENT_USER
            )
        )
        """
    )

    # Agent decisions inherit ownership from their retrieval event.
    op.execute(
        """
        ALTER TABLE public.agent_decisions
        ENABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        CREATE POLICY phase_f_agent_decisions_workspace_select
        ON public.agent_decisions
        FOR SELECT
        TO PUBLIC
        USING (
            EXISTS (
                SELECT 1
                FROM public.retrieval_events AS r
                WHERE r.id = agent_decisions.retrieval_event_id
                  AND EXISTS (
                      SELECT 1
                      FROM public.memory_agent_workspace_grants AS g
                      WHERE g.workspace_id = r.workspace_id
                        AND g.role_name = CURRENT_USER
                  )
            )
        )
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP POLICY IF EXISTS
            phase_f_agent_decisions_workspace_select
        ON public.agent_decisions
        """
    )
    op.execute(
        """
        ALTER TABLE public.agent_decisions
        DISABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        DROP POLICY IF EXISTS
            phase_f_retrieval_events_workspace_select
        ON public.retrieval_events
        """
    )
    op.execute(
        """
        ALTER TABLE public.retrieval_events
        DISABLE ROW LEVEL SECURITY
        """
    )

    op.execute(
        """
        DROP POLICY IF EXISTS
            phase_f_claim_versions_workspace_select
        ON public.claim_versions
        """
    )
    op.execute(
        """
        ALTER TABLE public.claim_versions
        DISABLE ROW LEVEL SECURITY
        """
    )
