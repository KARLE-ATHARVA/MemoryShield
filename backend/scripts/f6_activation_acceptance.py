"""Test-only F6 activation acceptance against an already C8-verified replay job.

Commands: preflight; activate --commit; replay-check. Do not store credentials in source.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

JOB = "31857ccb-e011-42a7-b3f1-cd9ab3770531"
ROOT = Path(__file__).resolve().parents[1]
CREDS = ROOT / ".phase_f_activator_credentials.json"


def db_url():
    if os.getenv("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    u = make_url(os.environ["TEST_DATABASE_URL"])
    if (u.database, u.host, u.port, u.username) not in {
        ("memoryshield_test", "localhost", 5434, "memoryshield"),
        ("memoryshield_test", "127.0.0.1", 5434, "memoryshield"),
    }:
        raise RuntimeError("ISOLATED_ADMIN_DATABASE_REQUIRED")
    return u


def admin_engine():
    return create_engine(db_url(), pool_pre_ping=True)


def activation_engine():
    if not CREDS.is_file() or CREDS.stat().st_mode & 0o077:
        raise RuntimeError("ACTIVATOR_CREDENTIALS_UNAVAILABLE_OR_UNSAFE")
    secret = json.loads(CREDS.read_text())
    if secret.get("role_name") != "memoryshield_activator":
        raise RuntimeError("UNEXPECTED_ACTIVATOR_IDENTITY")
    return create_engine(
        db_url().set(username="memoryshield_activator", password=secret["password"]),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
    )


def snapshot(conn):
    row = (
        conn.execute(
            text("""
        SELECT w.id AS workspace_id, w.workspace_key, w.revision,
               w.active_generation_id AS baseline, j.id AS job_id,
               j.candidate_generation_id AS candidate, j.status AS job_status,
               g.state AS candidate_state, g.base_revision,
               a.id AS approval_id, a.expires_at::timestamptz AS expires_at, a.issued_at::timestamptz AS issued_at,
               a.key_id, a.reviewer_id,
               v.id AS verification_id, v.input_fingerprint,
               v.decision AS verification_decision, v.policy_version,
               v.workspace_revision AS verification_revision,
               v.baseline_generation_id AS verification_baseline,
               (SELECT count(*) FROM public.memoryshield_f6_reviewer_key_revocations r
                 WHERE r.key_id=a.key_id) AS key_revocations,
               (SELECT count(*) FROM public.recovery_approval_v2_revocations r
                 WHERE r.approval_id=a.id) AS approval_revocations,
               (SELECT count(*) FROM public.memoryshield_f6_trusted_reviewer_keys t
                 WHERE t.key_id=a.key_id AND t.reviewer_id=a.reviewer_id) AS trusted_keys,
               clock_timestamp() AS db_now
        FROM public.recovery_jobs j
        JOIN public.memory_workspaces w ON w.id=j.plan->>'workspace_id'
        JOIN public.memory_generations g ON g.id=j.candidate_generation_id
        JOIN public.recovery_approvals_v2 a ON a.recovery_job_id=j.id
        JOIN public.recovery_verification_runs v ON v.recovery_job_id=j.id
          AND v.decision='passed' AND v.policy_version='phase-f-authoritative-v2'
          AND (v.results::jsonb->'approval_ids') @> jsonb_build_array(a.id)
        WHERE j.id=:job
        ORDER BY v.created_at DESC LIMIT 1
    """),
            {"job": JOB},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise RuntimeError("NO_SIGNED_VERIFIED_RECOVERY_FOR_JOB")
    return dict(row)


def preflight():
    engine = admin_engine()
    try:
        with engine.connect() as conn:
            if conn.scalar(text("SELECT current_user")) != "memoryshield":
                raise RuntimeError("ADMIN_IDENTITY_MISMATCH")
            if conn.scalar(text("SELECT current_database()")) != "memoryshield_test":
                raise RuntimeError("WRONG_DATABASE")
            rev = conn.scalar(text("SELECT version_num FROM alembic_version"))
            if rev != "f6c8a0000002":
                raise RuntimeError(f"F6_REVISION_REQUIRED: {rev}")
            r = snapshot(conn)
            print(f"job={r['job_id']} status={r['job_status']}")
            print(f"workspace={r['workspace_key']} revision={r['revision']}")
            print(
                f"baseline={r['baseline']} candidate={r['candidate']} state={r['candidate_state']}"
            )
            print(
                f"verification={r['verification_id']} decision={r['verification_decision']}"
            )
            print(f"approval={r['approval_id']} expires_at={r['expires_at']}")
            print(f"database_now={r['db_now']}")
            checks = {
                "JOB_VERIFYING": r["job_status"] == "verifying",
                "CANDIDATE_UNACTIVATED": r["candidate_state"] == "candidate",
                "REVISION_MATCHES": r["base_revision"]
                == r["revision"]
                == r["verification_revision"],
                "BASELINE_MATCHES": r["baseline"] == r["verification_baseline"],
                "VERIFICATION_PASSED": r["verification_decision"] == "passed",
                "APPROVAL_TIME_VALID": r["issued_at"] <= r["db_now"] < r["expires_at"],
                "TRUST_REGISTERED": r["trusted_keys"] == 1,
                "NO_REVOCATIONS": r["key_revocations"] == 0
                and r["approval_revocations"] == 0,
                "FINGERPRINT_PRESENT": bool(r["input_fingerprint"]),
            }
            for name, passed in checks.items():
                print(f"{'PASS' if passed else 'BLOCKED'}: {name}")
            if not all(checks.values()):
                raise RuntimeError("F6_PREFLIGHT_BLOCKED_NO_ACTIVATION_PERFORMED")
            print("PASS: F6 activation preflight; database unchanged")
            return r
    finally:
        engine.dispose()


def call_activation(r):
    engine = activation_engine()
    try:
        with engine.begin() as conn:
            role = conn.scalar(text("SELECT current_user"))
            if role != "memoryshield_activator":
                raise RuntimeError("RESTRICTED_ACTIVATOR_REQUIRED")
            revision = conn.scalar(
                text("""
                SELECT public.memoryshield_f6_activate(
                    :workspace, :job, :verification, :approval, :revision, :fingerprint
                )
            """),
                {
                    "workspace": r["workspace_id"],
                    "job": r["job_id"],
                    "verification": r["verification_id"],
                    "approval": r["approval_id"],
                    "revision": r["revision"],
                    "fingerprint": r["input_fingerprint"],
                },
            )
            print(f"Database activation returned revision={revision}")
    finally:
        engine.dispose()


def activate():
    before = preflight()
    call_activation(before)
    engine = admin_engine()
    try:
        with engine.connect() as conn:
            after = snapshot(conn)
            baseline_state = (
                conn.scalar(
                    text("SELECT state FROM memory_generations WHERE id=:id"),
                    {"id": before["baseline"]},
                )
                if before["baseline"]
                else None
            )
            checks = {
                "WORKSPACE_POINTER_CHANGED": after["baseline"] == before["candidate"],
                "REVISION_INCREMENTED": after["revision"] == before["revision"] + 1,
                "CANDIDATE_ACTIVE": after["candidate_state"] == "active",
                "RECOVERY_COMPLETED": after["job_status"] == "completed",
                "BASELINE_RETIRED": before["baseline"] is None
                or baseline_state == "retired",
            }
            for name, passed in checks.items():
                print(f"{'PASS' if passed else 'FAIL'}: {name}")
            if not all(checks.values()):
                raise RuntimeError("F6_POSTCOMMIT_VALIDATION_FAILED_INSPECT_DATABASE")
            print("PASS: F6 atomic activation persisted")
    finally:
        engine.dispose()


def replay_check():
    admin = admin_engine()
    try:
        with admin.connect() as conn:
            before = snapshot(conn)
    finally:
        admin.dispose()
    if before["job_status"] != "completed" or before["baseline"] != before["candidate"]:
        raise RuntimeError("RUN_SUCCESSFUL_ACTIVATION_BEFORE_REPLAY_CHECK")
    try:
        call_activation(before)
    except DBAPIError as exc:
        print(f"PASS: Replay activation rejected ({type(exc.orig).__name__})")
    else:
        raise RuntimeError("SECURITY_FAILURE: replay activation unexpectedly succeeded")
    admin = admin_engine()
    try:
        with admin.connect() as conn:
            after = snapshot(conn)
            if (after["baseline"], after["revision"], after["job_status"]) != (
                before["baseline"],
                before["revision"],
                before["job_status"],
            ):
                raise RuntimeError("FAILED_REPLAY_CHANGED_DATABASE_STATE")
            print("PASS: Replayed activation left workspace unchanged")
    finally:
        admin.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "activate", "replay-check"))
    parser.add_argument("--commit", action="store_true", help="Required for activation")
    args = parser.parse_args()
    if args.command == "preflight":
        preflight()
    elif args.command == "activate":
        if not args.commit:
            raise RuntimeError("EXPLICIT_COMMIT_FLAG_REQUIRED")
        activate()
    else:
        replay_check()


if __name__ == "__main__":
    main()
