"""Add standalone signed V2 recovery approvals and verifier read isolation.

Revision ID: f5c8a0000001
Revises: f5c6j0000001

V1 approvals remain non-authoritative. Migration creates no privileged roles.
"""

from alembic import op
import sqlalchemy as sa

revision = "f5c8a0000001"
down_revision = "f5c6j0000001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "recovery_approvals_v2",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(36), sa.ForeignKey("memory_workspaces.id"), nullable=False),
        sa.Column("recovery_job_id", sa.String(36), sa.ForeignKey("recovery_jobs.id"), nullable=False),
        sa.Column("candidate_generation_id", sa.String(36), sa.ForeignKey("memory_generations.id"), nullable=False),
        sa.Column("workspace_revision", sa.Integer(), nullable=False),
        sa.Column("candidate_fingerprint", sa.String(64), nullable=False),
        sa.Column("evidence_manifest", sa.JSON(), nullable=False),
        sa.Column("requester_id", sa.String(255), nullable=False),
        sa.Column("reviewer_id", sa.String(255), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("issued_at", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.String(64), nullable=False),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("candidate_fingerprint ~ '^[0-9a-f]{64}$'", name="ck_recovery_v2_fingerprint"),
        sa.CheckConstraint("decision IN ('approved', 'rejected')", name="ck_recovery_v2_decision"),
        sa.CheckConstraint("length(trim(reviewer_id)) > 0 AND length(trim(signature)) > 0", name="ck_recovery_v2_identity"),
        sa.CheckConstraint("reviewer_id <> requester_id", name="ck_recovery_v2_no_self_review"),
    )
    op.create_index("ix_recovery_approvals_v2_job", "recovery_approvals_v2", ["recovery_job_id"])
    op.create_table(
        "recovery_approval_v2_revocations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("approval_id", sa.String(64), sa.ForeignKey("recovery_approvals_v2.id"), nullable=False, unique=True),
        sa.Column("revoked_by", sa.String(255), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
    )
    op.execute("REVOKE ALL ON public.recovery_approvals_v2 FROM PUBLIC")
    op.execute("REVOKE ALL ON public.recovery_approval_v2_revocations FROM PUBLIC")

    op.execute("""
    CREATE FUNCTION memoryshield_guard_v2_approval_insert()
    RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE job_ws varchar; actual_candidate varchar; candidate_ws varchar;
    BEGIN
        SELECT plan ->> 'workspace_id', candidate_generation_id
        INTO job_ws, actual_candidate FROM recovery_jobs WHERE id = NEW.recovery_job_id;
        SELECT workspace_id INTO candidate_ws
        FROM memory_generations WHERE id = NEW.candidate_generation_id;
        IF job_ws IS DISTINCT FROM NEW.workspace_id
            OR actual_candidate IS DISTINCT FROM NEW.candidate_generation_id
            OR candidate_ws IS DISTINCT FROM NEW.workspace_id THEN
            RAISE EXCEPTION 'V2 approval candidate/workspace mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END; $$;
    """)
    op.execute("""
        CREATE TRIGGER trg_recovery_v2_ownership
        BEFORE INSERT ON public.recovery_approvals_v2
        FOR EACH ROW EXECUTE FUNCTION memoryshield_guard_v2_approval_insert()
    """)
    op.execute("""
    CREATE FUNCTION memoryshield_v2_append_only()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION 'Authoritative verification evidence is append-only'
            USING ERRCODE = '23514';
    END; $$;
    """)
    for table in (
        "recovery_approvals_v2", "recovery_approval_v2_revocations",
        "recovery_verification_runs",
    ):
        op.execute(f"""
            CREATE TRIGGER trg_{table}_v2_immutable
            BEFORE UPDATE OR DELETE ON public.{table}
            FOR EACH ROW EXECUTE FUNCTION memoryshield_v2_append_only()
        """)
    # Existing agent RLS remains unchanged. A trusted separately
    # authenticated verifier requires read-only access through explicit
    # policy and separately provisioned SELECT table privileges.
    for table in (
        "memory_workspaces", "memory_generations", "generation_claim_versions",
        "claims", "claim_versions", "sources", "retrieval_events", "agent_decisions",
    ):
        op.execute(f"""
            CREATE POLICY phase_f_v2_verifier_read
            ON public.{table} FOR SELECT TO PUBLIC
            USING (CURRENT_USER = 'memoryshield_verifier')
        """)


def downgrade() -> None:
    raise RuntimeError("V2 approval and verification history must remain immutable")
