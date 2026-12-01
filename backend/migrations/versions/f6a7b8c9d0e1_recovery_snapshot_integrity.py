"""Freeze recovery candidate memberships and record their digest."""

import sqlalchemy as sa
from alembic import op

revision = "f6a7b8c9d0e1"
down_revision = "e5f6a7b8c9d0"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "recovery_jobs",
        sa.Column("candidate_membership_digest", sa.String(64), nullable=True),
    )
    op.execute("""CREATE FUNCTION memoryshield_guard_recovery_membership() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF (TG_OP <> 'INSERT' AND EXISTS (SELECT 1 FROM recovery_jobs WHERE candidate_generation_id = OLD.generation_id)) OR (TG_OP <> 'DELETE' AND EXISTS (SELECT 1 FROM recovery_jobs WHERE candidate_generation_id = NEW.generation_id)) THEN
        RAISE EXCEPTION 'Recovery candidate membership is frozen' USING ERRCODE = '23514';
      END IF;
      IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
      RETURN NEW;
    END; $$""")
    op.execute(
        "CREATE TRIGGER trg_recovery_membership_frozen BEFORE INSERT OR UPDATE OR DELETE ON generation_claim_versions FOR EACH ROW EXECUTE FUNCTION memoryshield_guard_recovery_membership()"
    )
    op.execute("""CREATE FUNCTION memoryshield_guard_recovery_job() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE expected_workspace text; actual_workspace text;
    BEGIN
      IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'Recovery jobs cannot be deleted' USING ERRCODE = '23514'; END IF;
      IF OLD.candidate_generation_id IS NOT NULL AND (NEW.candidate_generation_id IS DISTINCT FROM OLD.candidate_generation_id OR NEW.candidate_membership_digest IS DISTINCT FROM OLD.candidate_membership_digest OR NEW.incident_id IS DISTINCT FROM OLD.incident_id OR NEW.plan IS DISTINCT FROM OLD.plan) THEN
        RAISE EXCEPTION 'Recovery candidate association and plan are immutable' USING ERRCODE = '23514';
      END IF;
      IF NEW.candidate_generation_id IS NOT NULL THEN
        SELECT workspace_id INTO expected_workspace FROM incidents WHERE id = NEW.incident_id;
        SELECT workspace_id INTO actual_workspace FROM memory_generations WHERE id = NEW.candidate_generation_id;
        IF expected_workspace IS NULL OR actual_workspace IS DISTINCT FROM expected_workspace THEN RAISE EXCEPTION 'Recovery candidate workspace mismatch' USING ERRCODE = '23514'; END IF;
      END IF;
      RETURN NEW;
    END; $$""")
    op.execute(
        "CREATE TRIGGER trg_recovery_job_guard BEFORE UPDATE OR DELETE ON recovery_jobs FOR EACH ROW EXECUTE FUNCTION memoryshield_guard_recovery_job()"
    )


def downgrade():
    op.execute("DROP TRIGGER trg_recovery_job_guard ON recovery_jobs")
    op.execute("DROP FUNCTION memoryshield_guard_recovery_job()")
    op.execute(
        "DROP TRIGGER trg_recovery_membership_frozen ON generation_claim_versions"
    )
    op.execute("DROP FUNCTION memoryshield_guard_recovery_membership()")
    op.drop_column("recovery_jobs", "candidate_membership_digest")
