"""Add forensic case actor and reason metadata."""

import sqlalchemy as sa
from alembic import op

revision = "d4e5f6a7b8c9"
down_revision = "c3d4e5f6a7b8"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "incidents", sa.Column("reason", sa.Text(), nullable=False, server_default="")
    )
    op.add_column(
        "incidents",
        sa.Column("actor_id", sa.String(150), nullable=False, server_default="system"),
    )


def downgrade():
    op.drop_column("incidents", "actor_id")
    op.drop_column("incidents", "reason")
