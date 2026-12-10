"""Role-gated, atomic F6 activation using persisted C8 V2 authority.

Revision ID: f6c8a0000002
Revises: f5c8a0000001

Activation requires a separately restricted database role and must never be
exposed to ordinary API credentials. Existing C8 evidence is retained.
"""

from alembic import op

revision = "f6c8a0000002"
down_revision = "f5c8a0000001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Local trust-anchor metadata is created explicitly by the administrator.
    # Neither ordinary agents nor the activator can create or modify keys.
    op.execute(r"""
    CREATE TABLE public.memoryshield_f6_trusted_reviewer_keys (
       key_id text PRIMARY KEY,
       reviewer_id text NOT NULL CHECK (length(btrim(reviewer_id)) > 0),
       public_key_base64 text NOT NULL CHECK (length(public_key_base64) = 44),
       created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
       CHECK (length(btrim(key_id)) > 0)
    );
    CREATE TABLE public.memoryshield_f6_reviewer_key_revocations (
       key_id text PRIMARY KEY REFERENCES public.memoryshield_f6_trusted_reviewer_keys(key_id),
       reason text NOT NULL CHECK (length(btrim(reason)) > 0),
       revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );
    REVOKE ALL ON TABLE public.memoryshield_f6_trusted_reviewer_keys FROM PUBLIC;
    REVOKE ALL ON TABLE public.memoryshield_f6_reviewer_key_revocations FROM PUBLIC;
    CREATE FUNCTION public.memoryshield_f6_immutable_trust()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      RAISE EXCEPTION 'F6 trusted review authority is append-only'
       USING ERRCODE = '23514';
    END; $$;
    CREATE TRIGGER trg_f6_trust_immutable
      BEFORE UPDATE OR DELETE ON public.memoryshield_f6_trusted_reviewer_keys
      FOR EACH ROW EXECUTE FUNCTION public.memoryshield_f6_immutable_trust();
    CREATE TRIGGER trg_f6_key_revocations_immutable
      BEFORE UPDATE OR DELETE ON public.memoryshield_f6_reviewer_key_revocations
      FOR EACH ROW EXECUTE FUNCTION public.memoryshield_f6_immutable_trust();
    """)
    # Scope trigger exceptions to a trusted DEFINER invocation AND the distinct
    # restricted activator login; custom PostgreSQL GUCs alone are spoofable.
    op.execute(r"""
    CREATE OR REPLACE FUNCTION public.memoryshield_guard_recovery_generation()
    RETURNS trigger LANGUAGE plpgsql AS $guard$
    DECLARE
      linked_job text;
      activation_job text;
      authorized_transition boolean;
    BEGIN
      SELECT id INTO linked_job FROM public.recovery_jobs
        WHERE candidate_generation_id = OLD.id LIMIT 1;
      IF linked_job IS NOT NULL THEN
        IF TG_OP = 'DELETE' THEN
          RAISE EXCEPTION 'Recovery candidate generation is frozen' USING ERRCODE='23514';
        END IF;
        IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
          OR NEW.base_revision IS DISTINCT FROM OLD.base_revision
          OR NEW.id IS DISTINCT FROM OLD.id THEN
          RAISE EXCEPTION 'Recovery candidate identity is frozen' USING ERRCODE='23514';
        END IF;
        activation_job := nullif(current_setting('memoryshield.f6_activation_job', true), '');
        authorized_transition := (
           session_user = 'memoryshield_activator'
           AND current_user = 'memoryshield'
           AND activation_job IS NOT NULL
           AND (
             (OLD.state='candidate' AND NEW.state='active'
               AND linked_job=activation_job)
             OR (OLD.state='active' AND NEW.state='retired'
               AND EXISTS (
                 SELECT 1 FROM public.recovery_jobs new_job
                 WHERE new_job.id=activation_job
                   AND (new_job.plan->>'workspace_id')=OLD.workspace_id
               ))
           )
        );
        IF NEW.state IS DISTINCT FROM OLD.state AND NOT authorized_transition THEN
          RAISE EXCEPTION 'Recovery candidate state is frozen' USING ERRCODE='23514';
        END IF;
      END IF;
      IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
      RETURN NEW;
    END;
    $guard$;
    """)
    op.execute(r"""
    CREATE FUNCTION public.memoryshield_f6_activate(
       p_workspace text, p_job text, p_verification text,
       p_approval text, p_revision integer, p_fingerprint text
    ) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $f6$
    DECLARE
      w public.memory_workspaces%ROWTYPE;
      j public.recovery_jobs%ROWTYPE;
      g public.memory_generations%ROWTYPE;
      v public.recovery_verification_runs%ROWTYPE;
      a public.recovery_approvals_v2%ROWTYPE;
      previous_state text;
    BEGIN
      IF session_user <> 'memoryshield_activator' THEN
        RAISE EXCEPTION 'F6_ROLE_REQUIRED' USING ERRCODE='42501';
      END IF;
      IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'F6_READ_COMMITTED_REQUIRED' USING ERRCODE='23514';
      END IF;
      IF p_fingerprint !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'F6_FINGERPRINT_INVALID' USING ERRCODE='23514';
      END IF;
      -- Lock revocations BEFORE any table snapshot, and retain that lock
      -- until commit. New revocation inserts require ROW EXCLUSIVE and must
      -- wait. Under READ COMMITTED, approvals already revoked before lock
      -- acquisition are visible to the later SELECT.
      LOCK TABLE public.recovery_approval_v2_revocations IN SHARE MODE;
      -- Serialize activation with reviewer-key revocations as well.
      -- No approval remains valid after either revocation is committed.
      LOCK TABLE public.memoryshield_f6_reviewer_key_revocations IN SHARE MODE;
      LOCK TABLE public.memoryshield_f6_trusted_reviewer_keys IN SHARE MODE;
      SELECT * INTO w FROM public.memory_workspaces
        WHERE id=p_workspace FOR UPDATE;
      IF NOT FOUND OR w.revision IS DISTINCT FROM p_revision THEN
        RAISE EXCEPTION 'F6_WORKSPACE_STALE' USING ERRCODE='23514';
      END IF;
      SELECT * INTO j FROM public.recovery_jobs WHERE id=p_job FOR UPDATE;
      IF NOT FOUND OR j.plan->>'workspace_id' IS DISTINCT FROM w.id
        OR j.candidate_generation_id IS NULL
        OR j.status <> 'verifying' THEN
        RAISE EXCEPTION 'F6_JOB_NOT_ELIGIBLE' USING ERRCODE='23514';
      END IF;
      SELECT * INTO g FROM public.memory_generations
        WHERE id=j.candidate_generation_id FOR UPDATE;
      IF NOT FOUND OR g.workspace_id IS DISTINCT FROM w.id
        OR g.base_revision IS DISTINCT FROM w.revision
        OR g.state <> 'candidate' THEN
        RAISE EXCEPTION 'F6_CANDIDATE_STALE' USING ERRCODE='23514';
      END IF;
      SELECT * INTO v FROM public.recovery_verification_runs
        WHERE id=p_verification;
      IF NOT FOUND OR v.decision <> 'passed'
        OR v.policy_version <> 'phase-f-authoritative-v2'
        OR v.workspace_id IS DISTINCT FROM w.id
        OR v.recovery_job_id IS DISTINCT FROM j.id
        OR v.candidate_generation_id IS DISTINCT FROM g.id
        OR v.workspace_revision IS DISTINCT FROM w.revision
        OR v.baseline_generation_id IS DISTINCT FROM w.active_generation_id
        OR v.input_fingerprint IS DISTINCT FROM p_fingerprint
        OR v.results->>'verifier_role' IS DISTINCT FROM 'memoryshield_verifier'
        OR COALESCE(jsonb_array_length(COALESCE((v.results::jsonb)->'failure_codes', '[]'::jsonb)), 999) <> 0
        OR NOT (v.results::jsonb->'approval_ids' @> jsonb_build_array(p_approval)) THEN
        RAISE EXCEPTION 'F6_VERIFICATION_UNTRUSTED' USING ERRCODE='23514';
      END IF;
      SELECT * INTO a FROM public.recovery_approvals_v2
        WHERE id=p_approval FOR SHARE;
      IF NOT FOUND OR a.workspace_id IS DISTINCT FROM w.id
        OR a.recovery_job_id IS DISTINCT FROM j.id
        OR a.candidate_generation_id IS DISTINCT FROM g.id
        OR a.workspace_revision IS DISTINCT FROM w.revision
        OR a.candidate_fingerprint IS DISTINCT FROM p_fingerprint
        OR a.decision <> 'approved'
        OR a.requester_id IS DISTINCT FROM j.plan->>'created_by'
        OR a.reviewer_id = a.requester_id
        OR a.evidence_manifest::jsonb IS DISTINCT FROM (v.results->'manifest')::jsonb
        OR a.expires_at::timestamptz <= clock_timestamp()
        OR a.issued_at::timestamptz > clock_timestamp()
        OR NOT EXISTS (
           SELECT 1 FROM public.memoryshield_f6_trusted_reviewer_keys trusted
           WHERE trusted.key_id=a.key_id AND trusted.reviewer_id=a.reviewer_id
        )
        OR EXISTS (
           SELECT 1 FROM public.memoryshield_f6_reviewer_key_revocations r
           WHERE r.key_id=a.key_id
        )
        OR EXISTS (SELECT 1 FROM public.recovery_approval_v2_revocations
                   WHERE approval_id=a.id) THEN
        RAISE EXCEPTION 'F6_APPROVAL_INVALID_OR_REVOKED' USING ERRCODE='23514';
      END IF;
      IF w.active_generation_id IS NOT NULL THEN
        SELECT state INTO previous_state FROM public.memory_generations
          WHERE id=w.active_generation_id AND workspace_id=w.id FOR UPDATE;
        IF previous_state IS DISTINCT FROM 'active' THEN
          RAISE EXCEPTION 'F6_BASELINE_NOT_ACTIVE' USING ERRCODE='23514';
        END IF;
      END IF;
      -- Guarded transition happens in the same transaction as pointer update.
      PERFORM set_config('memoryshield.f6_activation_job', j.id, true);
      IF w.active_generation_id IS NOT NULL THEN
        UPDATE public.memory_generations SET state='retired'
          WHERE id=w.active_generation_id AND workspace_id=w.id;
      END IF;
      UPDATE public.memory_generations SET state='active' WHERE id=g.id;
      UPDATE public.memory_workspaces SET active_generation_id=g.id,
          revision=revision+1 WHERE id=w.id;
      UPDATE public.recovery_jobs SET status='completed' WHERE id=j.id;
      INSERT INTO public.memory_security_audit
        (id, workspace_id, actor_id, actor_role, operation, target_id,
         old_status, new_status, reason, policy_version, created_at)
      VALUES (gen_random_uuid()::text, w.id, session_user, 'activator',
         'recovery_activate_v2', g.id, 'candidate', 'active',
         'verification=' || v.id || '; approval=' || a.id,
         'phase-f-atomic-activation-v1', clock_timestamp());
      PERFORM set_config('memoryshield.f6_activation_job', '', true);
      RETURN w.revision + 1;
    END;
    $f6$;
    """)
    op.execute("REVOKE ALL ON FUNCTION public.memoryshield_f6_activate(text,text,text,text,integer,text) FROM PUBLIC")
    # Privilege is deliberately granted by an explicit, separately authenticated
    # provisioning command after migration. Role does not yet need to exist.


def downgrade() -> None:
    raise RuntimeError("Atomic recovery evidence and authorization must not be downgraded")
