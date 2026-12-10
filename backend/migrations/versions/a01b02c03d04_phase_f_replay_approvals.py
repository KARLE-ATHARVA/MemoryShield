"""Add append-only, non-authoritative replay approval evidence.

Approval signatures are verified by the application against a trusted
external public-key registry. Database rows alone do not grant recovery
verification or activation authority.

Revision ID: a01b02c03d04
Revises: ff4a5b6c7d8e
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a01b02c03d04"
down_revision = "ff4a5b6c7d8e"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "recovery_replay_approvals",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), nullable=False),
        sa.Column("recovery_job_id", sa.String(64), nullable=False),
        sa.Column("fixture_id", sa.String(64), nullable=False),
        sa.Column("fixture_digest", sa.String(64), nullable=False),
        sa.Column("requester_id", sa.String(255), nullable=False),
        sa.Column("reviewer_id", sa.String(255), nullable=False),
        sa.Column("evidence_reference", sa.Text(), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        # Preserve the exact signed ISO-8601 representations.
        sa.Column("issued_at", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.String(64), nullable=False),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["fixture_id"],
            ["recovery_replay_fixtures.id"],
            name="fk_replay_approval_fixture",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "fixture_digest ~ '^[0-9a-f]{64}$'",
            name="ck_replay_approval_digest",
        ),
        sa.CheckConstraint(
            "requester_id <> reviewer_id",
            name="ck_replay_approval_no_self_review",
        ),
        sa.CheckConstraint(
            "length(trim(requester_id)) > 0 "
            "AND length(trim(reviewer_id)) > 0 "
            "AND length(trim(evidence_reference)) > 0 "
            "AND length(trim(key_id)) > 0 "
            "AND length(trim(signature)) > 0",
            name="ck_replay_approval_required_fields",
        ),
        sa.CheckConstraint(
            "decision IN ('approved', 'rejected')",
            name="ck_replay_approval_decision",
        ),
    )

    op.create_index(
        "ix_replay_approvals_fixture",
        "recovery_replay_approvals",
        ["fixture_id"],
    )

    op.create_index(
        "ix_replay_approvals_workspace_job",
        "recovery_replay_approvals",
        ["workspace_id", "recovery_job_id"],
    )

    op.create_table(
        "recovery_replay_approval_revocations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("approval_id", sa.String(64), nullable=False),
        sa.Column("workspace_id", sa.String(64), nullable=False),
        sa.Column("revoked_by", sa.String(255), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "revoked_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["recovery_replay_approvals.id"],
            name="fk_replay_approval_revocation",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "approval_id",
            name="uq_replay_approval_one_revocation",
        ),
        sa.CheckConstraint(
            "length(trim(revoked_by)) > 0 AND length(trim(reason)) > 0",
            name="ck_replay_revocation_required_fields",
        ),
    )

    op.create_index(
        "ix_replay_revocations_workspace",
        "recovery_replay_approval_revocations",
        ["workspace_id"],
    )

    # Validate relationships using the existing immutable fixture.
    op.execute(
        """
        CREATE FUNCTION memoryshield_check_replay_approval()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            fixture_workspace varchar;
            fixture_job varchar;
        BEGIN
            SELECT workspace_id, recovery_job_id
              INTO fixture_workspace, fixture_job
              FROM recovery_replay_fixtures
             WHERE id = NEW.fixture_id;

            IF NOT FOUND
               OR fixture_workspace IS DISTINCT FROM NEW.workspace_id
               OR fixture_job IS DISTINCT FROM NEW.recovery_job_id
            THEN
                RAISE EXCEPTION
                    'Replay approval fixture ownership mismatch'
                    USING ERRCODE = '23514';
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_replay_approval_ownership
        BEFORE INSERT ON recovery_replay_approvals
        FOR EACH ROW
        EXECUTE FUNCTION memoryshield_check_replay_approval();
        """
    )

    op.execute(
        """
        CREATE FUNCTION memoryshield_check_replay_revocation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            approval_workspace varchar;
        BEGIN
            SELECT workspace_id
              INTO approval_workspace
              FROM recovery_replay_approvals
             WHERE id = NEW.approval_id;

            IF NOT FOUND
               OR approval_workspace IS DISTINCT FROM NEW.workspace_id
            THEN
                RAISE EXCEPTION
                    'Replay revocation approval ownership mismatch'
                    USING ERRCODE = '23514';
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_replay_revocation_ownership
        BEFORE INSERT ON recovery_replay_approval_revocations
        FOR EACH ROW
        EXECUTE FUNCTION memoryshield_check_replay_revocation();
        """
    )

    # Approval and revocation events are both append-only.
    # A revocation is an additional record, not an UPDATE.
    op.execute(
        """
        CREATE FUNCTION memoryshield_replay_approval_append_only()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION
                'Replay approval evidence is immutable'
                USING ERRCODE = '23514';
        END;
        $$;
        """
    )

    for table_name, trigger_name in (
        (
            "recovery_replay_approvals",
            "trg_replay_approval_immutable",
        ),
        (
            "recovery_replay_approval_revocations",
            "trg_replay_revocation_immutable",
        ),
    ):
        op.execute(
            f"""
            CREATE TRIGGER {trigger_name}
            BEFORE UPDATE OR DELETE ON {table_name}
            FOR EACH ROW
            EXECUTE FUNCTION memoryshield_replay_approval_append_only();
            """
        )


def downgrade() -> None:
    raise RuntimeError(
        "Downgrade disabled: approval and revocation records "
        "are security audit evidence."
    )
