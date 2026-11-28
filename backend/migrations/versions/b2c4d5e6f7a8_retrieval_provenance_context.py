"""Add immutable retrieval workspace and generation context.

Revision ID: b2c4d5e6f7a8
Revises: a0b1c2d3e4f5
"""

import sqlalchemy as sa
from alembic import op

revision = "b2c4d5e6f7a8"
down_revision = "a0b1c2d3e4f5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "retrieval_events",
        sa.Column("workspace_id", sa.String(36), nullable=True),
    )
    op.add_column(
        "retrieval_events",
        sa.Column("generation_id", sa.String(36), nullable=True),
    )

    op.create_foreign_key(
        "fk_retrieval_workspace",
        "retrieval_events",
        "memory_workspaces",
        ["workspace_id"],
        ["id"],
    )

    op.create_foreign_key(
        "fk_retrieval_generation_workspace",
        "retrieval_events",
        "memory_generations",
        ["generation_id", "workspace_id"],
        ["id", "workspace_id"],
    )

    # Protect newly added provenance columns from being rewritten.
    op.execute(
        """
        CREATE FUNCTION memoryshield_guard_retrieval_context()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
               OR NEW.generation_id IS DISTINCT FROM OLD.generation_id
            THEN
                RAISE EXCEPTION
                    'Retrieval provenance context is immutable';
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_retrieval_context_immutable
        BEFORE UPDATE ON retrieval_events
        FOR EACH ROW
        EXECUTE FUNCTION memoryshield_guard_retrieval_context();
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TRIGGER trg_retrieval_context_immutable
        ON retrieval_events;
        """
    )
    op.execute("DROP FUNCTION memoryshield_guard_retrieval_context();")

    op.drop_constraint(
        "fk_retrieval_generation_workspace",
        "retrieval_events",
        type_="foreignkey",
    )

    op.drop_constraint(
        "fk_retrieval_workspace",
        "retrieval_events",
        type_="foreignkey",
    )

    op.drop_column("retrieval_events", "generation_id")
    op.drop_column("retrieval_events", "workspace_id")
