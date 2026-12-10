"""Persist Phase F verification evidence and narrowly permit verified activation."""

import sqlalchemy as sa
from alembic import op

revision = "fb0e1d2c3b4a"
down_revision = "fad1e2f3a4b5"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "recovery_verification_runs",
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
            "candidate_generation_id",
            sa.String(36),
            sa.ForeignKey("memory_generations.id"),
            nullable=False,
        ),
        sa.Column("baseline_generation_id", sa.String(36)),
        sa.Column("workspace_revision", sa.Integer(), nullable=False),
        sa.Column("input_fingerprint", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(40), nullable=False),
        sa.Column("decision", sa.String(30), nullable=False),
        sa.Column("results", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "decision IN ('pending', 'running', 'passed', 'failed', 'stale', 'insufficient_evidence')",
            name="ck_recovery_verification_decision",
        ),
    )
    op.create_index(
        "ix_recovery_verification_candidate",
        "recovery_verification_runs",
        ["candidate_generation_id", "created_at"],
    )
    op.create_index(
        "ix_recovery_verification_job",
        "recovery_verification_runs",
        ["recovery_job_id", "created_at"],
    )
    op.create_table(
        "recovery_reports",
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
            unique=True,
        ),
        sa.Column(
            "verification_id",
            sa.String(36),
            sa.ForeignKey("recovery_verification_runs.id"),
        ),
        sa.Column("disposition", sa.String(40), nullable=False),
        sa.Column("report", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True)),
    )
    # Keep the Phase E freeze, but allow a state transition only when a durable
    # passed run exactly binds this job/candidate.  A raw update without such a
    # run remains rejected by PostgreSQL.
    op.execute("""
    CREATE OR REPLACE FUNCTION memoryshield_guard_recovery_generation() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF EXISTS (SELECT 1 FROM recovery_jobs j WHERE j.candidate_generation_id = OLD.id) THEN
        IF TG_OP = 'DELETE' OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.base_revision IS DISTINCT FROM OLD.base_revision OR NEW.id IS DISTINCT FROM OLD.id THEN
          RAISE EXCEPTION 'Recovery candidate generation is frozen' USING ERRCODE = '23514';
        END IF;
        IF NEW.state IS DISTINCT FROM OLD.state AND NOT EXISTS (
          SELECT 1 FROM recovery_verification_runs v JOIN recovery_jobs j ON j.id=v.recovery_job_id
          WHERE j.candidate_generation_id=OLD.id AND v.candidate_generation_id=OLD.id AND v.decision='passed'
        ) THEN
          RAISE EXCEPTION 'Recovery candidate requires persisted verification' USING ERRCODE = '23514';
        END IF;
      END IF;
      IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
      RETURN NEW;
    END; $$;
    """)


def downgrade():
    raise RuntimeError(
        "Downgrade disabled: Phase F verification history is security evidence."
    )
