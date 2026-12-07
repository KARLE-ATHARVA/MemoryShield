"""Harden recovery approval immutability and workspace ownership."""

from alembic import op

revision = "fad1e2f3a4b5"
down_revision = "f9d0e1f2a3b4"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
    CREATE OR REPLACE FUNCTION memoryshield_guard_recovery_job()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $$
    DECLARE
        incident_workspace text;
        candidate_workspace text;
        has_approval boolean := false;
    BEGIN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'Recovery jobs cannot be deleted'
                USING ERRCODE = '23514';
        END IF;

        SELECT i.workspace_id
          INTO incident_workspace
          FROM incidents i
         WHERE i.id = NEW.incident_id;

        IF incident_workspace IS NULL THEN
            RAISE EXCEPTION 'Recovery incident unavailable'
                USING ERRCODE = '23514';
        END IF;

        -- The stored plan must identify the incident's workspace.
        IF NEW.plan::jsonb ->> 'workspace_id'
             IS DISTINCT FROM incident_workspace THEN
            RAISE EXCEPTION 'Recovery plan workspace mismatch'
                USING ERRCODE = '23514';
        END IF;

        -- Validate candidate ownership on INSERT as well as UPDATE.
        IF NEW.candidate_generation_id IS NOT NULL THEN
            SELECT g.workspace_id
              INTO candidate_workspace
              FROM memory_generations g
             WHERE g.id = NEW.candidate_generation_id;

            IF candidate_workspace IS NULL
               OR candidate_workspace IS DISTINCT FROM incident_workspace THEN
                RAISE EXCEPTION 'Recovery candidate workspace mismatch'
                    USING ERRCODE = '23514';
            END IF;
        END IF;

        IF TG_OP = 'INSERT' THEN
            IF NEW.status <> 'planned'
               OR NEW.candidate_generation_id IS NOT NULL
               OR NEW.candidate_membership_digest IS NOT NULL THEN
                RAISE EXCEPTION 'Invalid initial recovery job state'
                    USING ERRCODE = '23514';
            END IF;

            RETURN NEW;
        END IF;

        -- A recorded approval remains authoritative even if someone
        -- attempts to manipulate the job's status.
        SELECT EXISTS (
            SELECT 1
              FROM memory_security_audit a
             WHERE a.target_id = OLD.id
               AND a.workspace_id = incident_workspace
               AND a.operation = 'recovery_plan_approved'
               AND a.actor_role = 'reviewer'
        ) INTO has_approval;

        -- Prevent changes on the approval transition itself and
        -- after approval has been recorded.
        IF (
            OLD.status <> 'planned'
            OR NEW.status <> 'planned'
            OR has_approval
            OR OLD.candidate_generation_id IS NOT NULL
        ) THEN
            IF NEW.incident_id IS DISTINCT FROM OLD.incident_id
               OR NEW.plan::jsonb IS DISTINCT FROM OLD.plan::jsonb THEN
                RAISE EXCEPTION 'Approved recovery plan is immutable'
                    USING ERRCODE = '23514';
            END IF;
        END IF;

        -- Once approved, never return to the unapproved state.
        IF (OLD.status <> 'planned' OR has_approval)
           AND NEW.status = 'planned' THEN
            RAISE EXCEPTION 'Recovery approval cannot be reset'
                USING ERRCODE = '23514';
        END IF;

        -- Only a planned job may enter the approved state.
        IF NEW.status = 'approved'
           AND OLD.status <> 'planned'
           AND OLD.status <> 'approved' THEN
            RAISE EXCEPTION 'Invalid recovery approval transition'
                USING ERRCODE = '23514';
        END IF;

        -- Preserve existing candidate association and digest.
        IF OLD.candidate_generation_id IS NOT NULL THEN
            IF NEW.candidate_generation_id
                   IS DISTINCT FROM OLD.candidate_generation_id
               OR NEW.candidate_membership_digest
                   IS DISTINCT FROM OLD.candidate_membership_digest THEN
                RAISE EXCEPTION 'Recovery candidate association is immutable'
                    USING ERRCODE = '23514';
            END IF;
        END IF;

        RETURN NEW;
    END;
    $$;
    """)

    op.execute("""
    DROP TRIGGER IF EXISTS trg_recovery_job_guard
    ON recovery_jobs;
    """)

    op.execute("""
    CREATE TRIGGER trg_recovery_job_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON recovery_jobs
    FOR EACH ROW
    EXECUTE FUNCTION memoryshield_guard_recovery_job();
    """)


def downgrade():
    raise RuntimeError(
        "Downgrade disabled: restoring the older guard "
        "would weaken recovery approval protections."
    )
