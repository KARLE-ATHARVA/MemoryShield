"""Use JSONB comparison for the recovery job guard."""

from alembic import op

revision = "f7b8c9d0e1f2"
down_revision = "f6a7b8c9d0e1"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE OR REPLACE FUNCTION memoryshield_guard_recovery_job() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE expected_workspace text; actual_workspace text;
    BEGIN
      IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'Recovery jobs cannot be deleted' USING ERRCODE = '23514'; END IF;
      IF OLD.candidate_generation_id IS NOT NULL AND (NEW.candidate_generation_id IS DISTINCT FROM OLD.candidate_generation_id OR NEW.candidate_membership_digest IS DISTINCT FROM OLD.candidate_membership_digest OR NEW.incident_id IS DISTINCT FROM OLD.incident_id OR NEW.plan::jsonb IS DISTINCT FROM OLD.plan::jsonb) THEN
        RAISE EXCEPTION 'Recovery candidate association and plan are immutable' USING ERRCODE = '23514';
      END IF;
      IF NEW.candidate_generation_id IS NOT NULL THEN
        SELECT workspace_id INTO expected_workspace FROM incidents WHERE id = NEW.incident_id;
        SELECT workspace_id INTO actual_workspace FROM memory_generations WHERE id = NEW.candidate_generation_id;
        IF expected_workspace IS NULL OR actual_workspace IS DISTINCT FROM expected_workspace THEN RAISE EXCEPTION 'Recovery candidate workspace mismatch' USING ERRCODE = '23514'; END IF;
      END IF;
      RETURN NEW;
    END; $$""")


def downgrade():
    # Retain the corrected guard: replacing it with a known-broken function
    # would prevent ordinary recovery job updates.
    pass
