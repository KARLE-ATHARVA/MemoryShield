"""Phase F: workspace-scoped insertion policies for agent history.

Revision ID: f5c6h0000001
Revises: f6c6f0000001

No table privileges are granted.
Recovery activation remains disabled.
"""

from __future__ import annotations

from alembic import op

revision = "f5c6h0000001"
down_revision = "f6c6f0000001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # An authorized database identity may create retrieval records
    # only for workspaces assigned to that identity.
    op.execute(
        """
        CREATE POLICY phase_f_retrieval_events_workspace_insert
        ON public.retrieval_events
        FOR INSERT
        TO PUBLIC
        WITH CHECK (
            EXISTS (
                SELECT 1
                FROM public.memory_agent_workspace_grants AS g
                WHERE g.workspace_id = retrieval_events.workspace_id
                  AND g.role_name = CURRENT_USER
            )
        )
        """
    )

    # A decision must reference a visible retrieval belonging
    # to the identity's authorized workspace, and its run ID
    # must match the original retrieval.
    op.execute(
        """
        CREATE POLICY phase_f_agent_decisions_workspace_insert
        ON public.agent_decisions
        FOR INSERT
        TO PUBLIC
        WITH CHECK (
            EXISTS (
                SELECT 1
                FROM public.retrieval_events AS r
                WHERE r.id = agent_decisions.retrieval_event_id
                  AND r.run_id = agent_decisions.run_id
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
            phase_f_agent_decisions_workspace_insert
        ON public.agent_decisions
        """
    )

    op.execute(
        """
        DROP POLICY IF EXISTS
            phase_f_retrieval_events_workspace_insert
        ON public.retrieval_events
        """
    )
