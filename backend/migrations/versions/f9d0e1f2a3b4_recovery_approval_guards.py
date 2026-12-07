"""Protect approved recovery plans and validate recovery-job ownership."""

from alembic import op

revision = "f9d0e1f2a3b4"
down_revision = "f8c9d0e1f2a3"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        """
        CREATE OR REPLACE FUNCTION memoryshield_guard_recovery_job()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            incident_workspace varchar(36);
            candidate_workspace varchar(36);
            approval_exists boolean;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Recovery jobs cannot be deleted'
                    USING ERRCODE = '23514';
            END IF;

            SELECT workspace_id
            INTO incident_workspace
            FROM incidents
            WHERE id = NEW.incident_id;

            IF incident_workspace IS NULL THEN
                RAISE EXCEPTION 'Recovery incident unavailable'
                    USING ERRCODE = '23514';
            END IF;

            IF NEW.candidate_generation_id IS NOT NULL THEN
                SELECT workspace_id
                INTO candidate_workspace
                FROM memory_generations
                WHERE id = NEW.candidate_generation_id;

                IF candidate_workspace IS DISTINCT FROM incident_workspace THEN
                    RAISE EXCEPTION 'Recovery candidate workspace mismatch'
                        USING ERRCODE = '23514';
                END IF;
            END IF;

            IF TG_OP = 'UPDATE' THEN

                SELECT EXISTS (
                    SELECT 1
                    FROM memory_security_audit
                    WHERE operation = 'recovery_plan_approved'
                      AND target_id = OLD.id
                      AND workspace_id = incident_workspace
                )
                INTO approval_exists;

                IF (
                    OLD.status <> 'planned'
                    OR approval_exists
                    OR OLD.candidate_generation_id IS NOT NULL
                )
                AND (
                    NEW.incident_id IS DISTINCT FROM OLD.incident_id
                    OR NEW.plan::jsonb IS DISTINCT FROM OLD.plan::jsonb
                ) THEN
                    RAISE EXCEPTION 'Approved recovery plan is immutable'
                        USING ERRCODE = '23514';
                END IF;

                IF OLD.candidate_generation_id IS NOT NULL
                AND (
                    NEW.candidate_generation_id
                        IS DISTINCT FROM OLD.candidate_generation_id
                    OR NEW.candidate_membership_digest
                        IS DISTINCT FROM OLD.candidate_membership_digest
                ) THEN
                    RAISE EXCEPTION 'Recovery candidate association is immutable'
                        USING ERRCODE = '23514';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        DROP TRIGGER IF EXISTS trg_recovery_job_guard
        ON recovery_jobs
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_recovery_job_guard
        BEFORE INSERT OR UPDATE OR DELETE
        ON recovery_jobs
        FOR EACH ROW
        EXECUTE FUNCTION memoryshield_guard_recovery_job()
        """
    )


def downgrade():
    raise RuntimeError(
        "Downgrade is intentionally disabled: it would weaken "
        "recovery approval and workspace security."
    )
