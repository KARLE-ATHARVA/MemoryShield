"""Add optional artifact ownership without attributing legacy evidence."""

import sqlalchemy as sa
from alembic import op

revision = "e5f6a7b8c9d0"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "memory_artifacts", sa.Column("workspace_id", sa.String(36), nullable=True)
    )
    op.create_foreign_key(
        "fk_artifact_workspace",
        "memory_artifacts",
        "memory_workspaces",
        ["workspace_id"],
        ["id"],
    )
    op.create_index(
        "ix_memory_artifacts_workspace_id", "memory_artifacts", ["workspace_id"]
    )


def downgrade():
    op.drop_index("ix_memory_artifacts_workspace_id", table_name="memory_artifacts")
    op.drop_constraint("fk_artifact_workspace", "memory_artifacts", type_="foreignkey")
    op.drop_column("memory_artifacts", "workspace_id")
