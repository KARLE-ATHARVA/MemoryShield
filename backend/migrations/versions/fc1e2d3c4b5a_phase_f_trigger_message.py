"""Preserve the established recovery-freeze error contract."""

from alembic import op

revision = "fc1e2d3c4b5a"
down_revision = "fb0e1d2c3b4a"
branch_labels = None
depends_on = None


def upgrade():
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
          RAISE EXCEPTION 'Recovery candidate generation is frozen without persisted verification' USING ERRCODE = '23514';
        END IF;
      END IF;
      IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
      RETURN NEW;
    END; $$;
    """)


def downgrade():
    raise RuntimeError(
        "Downgrade disabled: recovery activation guard must not be weakened."
    )
