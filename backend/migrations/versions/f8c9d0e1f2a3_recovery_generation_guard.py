"""Prevent mutation or activation of recovery-linked generations."""

from alembic import op

revision = "f8c9d0e1f2a3"
down_revision = "f7b8c9d0e1f2"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE FUNCTION memoryshield_guard_recovery_generation() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF EXISTS (SELECT 1 FROM recovery_jobs WHERE candidate_generation_id = OLD.id) THEN
        IF TG_OP = 'DELETE' OR NEW.state IS DISTINCT FROM OLD.state OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.base_revision IS DISTINCT FROM OLD.base_revision OR NEW.id IS DISTINCT FROM OLD.id THEN
          RAISE EXCEPTION 'Recovery candidate generation is frozen' USING ERRCODE = '23514';
        END IF;
      END IF;
      IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
      RETURN NEW;
    END; $$""")
    op.execute(
        "CREATE TRIGGER trg_recovery_generation_guard BEFORE UPDATE OR DELETE ON memory_generations FOR EACH ROW EXECUTE FUNCTION memoryshield_guard_recovery_generation()"
    )


def downgrade():
    op.execute("DROP TRIGGER trg_recovery_generation_guard ON memory_generations")
    op.execute("DROP FUNCTION memoryshield_guard_recovery_generation()")
