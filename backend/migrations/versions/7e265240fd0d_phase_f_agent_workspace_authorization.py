"""Phase F: protected PostgreSQL role-to-workspace authorization mapping.

Revision ID: 7e265240fd0d
Revises: a01b02c03d04

This migration creates authorization metadata only.

It does NOT:
- grant ordinary API access to memory tables;
- authenticate an HTTP agent;
- enable RLS on memory tables;
- authorize recovery verification or activation.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "7e265240fd0d"
down_revision = "a01b02c03d04"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "memory_agent_workspace_grants",
        sa.Column(
            "role_name",
            sa.String(length=63),
            nullable=False,
        ),
        sa.Column(
            "workspace_id",
            sa.String(),
            sa.ForeignKey(
                "memory_workspaces.id",
                ondelete="RESTRICT",
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "role_name",
            "workspace_id",
            name="pk_memory_agent_workspace_grants",
        ),
        sa.CheckConstraint(
            "length(btrim(role_name)) > 0",
            name="ck_agent_workspace_role_not_empty",
        ),
        sa.CheckConstraint(
            "role_name <> 'memoryshield_api'",
            name="ck_agent_workspace_not_shared_api_role",
        ),
    )

    op.create_index(
        "ix_memory_agent_workspace_grants_workspace",
        "memory_agent_workspace_grants",
        ["workspace_id"],
    )

    # No access is granted to ordinary API roles.
    op.execute("REVOKE ALL ON TABLE memory_agent_workspace_grants FROM PUBLIC")

    # Defense in depth: deny access even if a non-owner
    # receives table privileges without an accompanying policy.
    op.execute("ALTER TABLE memory_agent_workspace_grants ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_index(
        "ix_memory_agent_workspace_grants_workspace",
        table_name="memory_agent_workspace_grants",
    )

    op.drop_table("memory_agent_workspace_grants")
