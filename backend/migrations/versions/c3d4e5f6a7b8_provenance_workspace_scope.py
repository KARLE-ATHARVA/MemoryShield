"""Scope newly-recorded dependency edges to a memory workspace.

Revision ID: c3d4e5f6a7b8
Revises: b2c4d5e6f7a8
"""

import sqlalchemy as sa
from alembic import op

revision = "c3d4e5f6a7b8"
down_revision = "b2c4d5e6f7a8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dependency_edges", sa.Column("workspace_id", sa.String(36), nullable=True)
    )
    op.create_foreign_key(
        "fk_dependency_edge_workspace",
        "dependency_edges",
        "memory_workspaces",
        ["workspace_id"],
        ["id"],
    )
    op.create_index("ix_dependency_workspace", "dependency_edges", ["workspace_id"])


def downgrade() -> None:
    op.drop_index("ix_dependency_workspace", table_name="dependency_edges")
    op.drop_constraint(
        "fk_dependency_edge_workspace", "dependency_edges", type_="foreignkey"
    )
    op.drop_column("dependency_edges", "workspace_id")
