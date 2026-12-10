"""Phase F: identity-bound RLS for workspace grants.

Revision ID: 686beafd16ba
Revises: 7e265240fd0d
"""

from __future__ import annotations

from alembic import op

revision = "686beafd16ba"
down_revision = "7e265240fd0d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Allow PostgreSQL identities to see their own workspace grants."""

    op.execute(
        """
        CREATE POLICY memory_agent_grants_own_role_select
        ON public.memory_agent_workspace_grants
        FOR SELECT
        TO PUBLIC
        USING (role_name = CURRENT_USER)
        """
    )


def downgrade() -> None:
    """Remove the identity-bound workspace grant policy."""

    op.execute(
        """
        DROP POLICY IF EXISTS memory_agent_grants_own_role_select
        ON public.memory_agent_workspace_grants
        """
    )
