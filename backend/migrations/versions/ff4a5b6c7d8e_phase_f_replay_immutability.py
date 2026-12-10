"""Enforce workspace ownership and append-only Phase F replay evidence.

This migration does not rewrite existing replay records.
Legacy records remain non-authoritative.
"""

from alembic import op

revision = "ff4a5b6c7d8e"
down_revision = "fe3f4d5c6b7a"
branch_labels = None
depends_on = None


def upgrade():
    # No previously persisted fixture or replay result may be
    # updated or deleted, regardless of application-side checks.
    op.execute("""
    CREATE FUNCTION memoryshield_replay_append_only()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION 'Recovery replay evidence is immutable'
            USING ERRCODE = '23514';
    END;
    $$;
    """)

    op.execute("""
    CREATE TRIGGER trg_replay_fixture_immutable
    BEFORE UPDATE OR DELETE ON recovery_replay_fixtures
    FOR EACH ROW
    EXECUTE FUNCTION memoryshield_replay_append_only();
    """)

    op.execute("""
    CREATE TRIGGER trg_replay_result_immutable
    BEFORE UPDATE OR DELETE ON recovery_replay_results
    FOR EACH ROW
    EXECUTE FUNCTION memoryshield_replay_append_only();
    """)

    # A fixture must refer to a recovery job and retrieval history
    # owned by the same workspace. Check this at INSERT time.
    op.execute("""
    CREATE FUNCTION memoryshield_validate_replay_fixture()
    RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE
        job_workspace TEXT;
        event_workspace TEXT;
        original_question TEXT;
    BEGIN
        SELECT plan ->> 'workspace_id'
          INTO job_workspace
          FROM recovery_jobs
         WHERE id = NEW.recovery_job_id;

        IF job_workspace IS NULL
           OR job_workspace <> NEW.workspace_id THEN
            RAISE EXCEPTION 'Replay fixture recovery job ownership mismatch'
                USING ERRCODE = '23514';
        END IF;

        SELECT workspace_id, query
          INTO event_workspace, original_question
          FROM retrieval_events
         WHERE id = NEW.original_retrieval_id;

        IF event_workspace IS NULL
           OR event_workspace <> NEW.workspace_id
           OR original_question IS DISTINCT FROM NEW.question THEN
            RAISE EXCEPTION 'Replay fixture historical ownership mismatch'
                USING ERRCODE = '23514';
        END IF;

        IF NEW.review_evidence::jsonb -> 'authoritative'
           IS DISTINCT FROM 'false'::jsonb THEN
            RAISE EXCEPTION 'Replay fixture approval is not authoritative'
                USING ERRCODE = '23514';
        END IF;

        RETURN NEW;
    END;
    $$;
    """)

    op.execute("""
    CREATE TRIGGER trg_replay_fixture_validate
    BEFORE INSERT ON recovery_replay_fixtures
    FOR EACH ROW
    EXECUTE FUNCTION memoryshield_validate_replay_fixture();
    """)

    # A result must belong to its fixture, its recovery candidate,
    # and that candidate's workspace.
    op.execute("""
    CREATE FUNCTION memoryshield_validate_replay_result()
    RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE
        fixture_workspace TEXT;
        fixture_job TEXT;
        expected_candidate TEXT;
        candidate_workspace TEXT;
    BEGIN
        SELECT workspace_id, recovery_job_id
          INTO fixture_workspace, fixture_job
          FROM recovery_replay_fixtures
         WHERE id = NEW.fixture_id;

        IF fixture_workspace IS NULL
           OR fixture_workspace <> NEW.workspace_id THEN
            RAISE EXCEPTION 'Replay result fixture ownership mismatch'
                USING ERRCODE = '23514';
        END IF;

        SELECT candidate_generation_id
          INTO expected_candidate
          FROM recovery_jobs
         WHERE id = fixture_job;

        SELECT workspace_id
          INTO candidate_workspace
          FROM memory_generations
         WHERE id = NEW.candidate_generation_id;

        IF expected_candidate IS NULL
           OR expected_candidate <> NEW.candidate_generation_id
           OR candidate_workspace IS NULL
           OR candidate_workspace <> NEW.workspace_id THEN
            RAISE EXCEPTION 'Replay result candidate ownership mismatch'
                USING ERRCODE = '23514';
        END IF;

        IF NEW.verification_run_id IS NOT NULL THEN
            RAISE EXCEPTION 'Authoritative replay binding is not enabled'
                USING ERRCODE = '23514';
        END IF;

        IF NEW.candidate_fingerprint IS NULL
           OR NEW.fixture_digest IS NULL
           OR NEW.candidate_fingerprint !~ '^[0-9a-f]{64}$'
           OR NEW.fixture_digest !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'Replay result fingerprints required'
                USING ERRCODE = '23514';
        END IF;

        IF NEW.assertions::jsonb -> 'authoritative'
           IS DISTINCT FROM 'false'::jsonb
           OR NEW.assertions::jsonb -> 'review_validation_pending'
           IS DISTINCT FROM 'true'::jsonb THEN
            RAISE EXCEPTION 'Replay result must remain observational'
                USING ERRCODE = '23514';
        END IF;

        RETURN NEW;
    END;
    $$;
    """)

    op.execute("""
    CREATE TRIGGER trg_replay_result_validate
    BEFORE INSERT ON recovery_replay_results
    FOR EACH ROW
    EXECUTE FUNCTION memoryshield_validate_replay_result();
    """)


def downgrade():
    raise RuntimeError("Downgrade disabled: replay evidence is security history.")
