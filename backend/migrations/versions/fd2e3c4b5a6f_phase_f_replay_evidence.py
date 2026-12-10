"""Add persistent Phase F replay fixtures and observed results.

Replay evidence is not authoritative until independent review,
workspace ownership, immutability, and verification policies are enforced.
"""

import sqlalchemy as sa
from alembic import op

revision = "fd2e3c4b5a6f"
down_revision = "fc1e2d3c4b5a"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "recovery_replay_fixtures",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.String(36),
            sa.ForeignKey("memory_workspaces.id"),
            nullable=False,
        ),
        sa.Column(
            "recovery_job_id",
            sa.String(36),
            sa.ForeignKey("recovery_jobs.id"),
            nullable=False,
        ),
        sa.Column(
            "original_retrieval_id",
            sa.String(36),
            sa.ForeignKey("retrieval_events.id"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("task_filters", sa.JSON(), nullable=False),
        sa.Column("expected", sa.JSON(), nullable=False),
        sa.Column("review_evidence", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.CheckConstraint(
            "kind IN ('impacted', 'benign')",
            name="ck_recovery_replay_fixture_kind",
        ),
        sa.UniqueConstraint(
            "recovery_job_id",
            "original_retrieval_id",
            "kind",
            name="uq_recovery_replay_fixture_task",
        ),
    )

    op.create_index(
        "ix_recovery_replay_fixture_job",
        "recovery_replay_fixtures",
        ["recovery_job_id", "kind"],
    )

    op.create_table(
        "recovery_replay_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.String(36),
            sa.ForeignKey("memory_workspaces.id"),
            nullable=False,
        ),
        sa.Column(
            "fixture_id",
            sa.String(36),
            sa.ForeignKey("recovery_replay_fixtures.id"),
            nullable=False,
        ),
        sa.Column(
            "verification_run_id",
            sa.String(36),
            sa.ForeignKey("recovery_verification_runs.id"),
            nullable=True,
        ),
        sa.Column(
            "candidate_generation_id",
            sa.String(36),
            sa.ForeignKey("memory_generations.id"),
            nullable=False,
        ),
        sa.Column("outcome", sa.String(30), nullable=False),
        sa.Column("answer", sa.Text(), nullable=True),
        sa.Column("retrieved_version_ids", sa.JSON(), nullable=False),
        sa.Column("assertions", sa.JSON(), nullable=False),
        sa.Column("model_used", sa.String(100), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.CheckConstraint(
            "outcome IN ('passed', 'failed', 'insufficient_evidence')",
            name="ck_recovery_replay_result_outcome",
        ),
    )

    op.create_index(
        "ix_recovery_replay_result_fixture",
        "recovery_replay_results",
        ["fixture_id", "created_at"],
    )
    op.create_index(
        "ix_recovery_replay_result_verification",
        "recovery_replay_results",
        ["verification_run_id"],
    )


def downgrade():
    raise RuntimeError("Downgrade disabled: replay records are recovery evidence.")
