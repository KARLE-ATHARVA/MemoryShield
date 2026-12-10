"""Local test-only C8 trusted-reviewer demonstration and verifier acceptance.

No production identity enrollment. The signing key and local trust anchor are
for isolated hackathon demonstration ONLY; not evidence of external reviewer auth.
Never imports the private signing key in the verifier execution path.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.models import (
    MemoryGeneration,
    MemoryWorkspace,
    RecoveryJob,
    RecoveryReplayFixture,
    RecoveryReplayResult,
)
from app.database.phase_f_connections import validate_privileged_connection
from app.memory.gateway import WorkspaceContext
from app.recovery.approval_v2 import (
    RecoveryApprovalV2,
    approval_message_v2,
    evidence_manifest,
)
from app.recovery.authoritative_v2 import AuthoritativeVerificationService
from app.recovery.planning import RecoveryPlanner
from app.recovery.replay_preflight import assess_replay_preflight
from app.recovery.verification import RecoveryVerificationService

ROOT = Path(__file__).resolve().parents[1]
KEYDIR = Path.home() / ".config" / "memoryshield" / "c8_local_demo"
PRIVATE = KEYDIR / "reviewer.key"
TRUST = KEYDIR / "trusted_public.json"
CREDENTIALS = ROOT / ".phase_f_verifier_credentials.json"


def test_url():
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")
    u = make_url(os.environ["TEST_DATABASE_URL"])
    if (u.database, u.host, u.port) not in {
        ("memoryshield_test", "localhost", 5434),
        ("memoryshield_test", "127.0.0.1", 5434),
    }:
        raise RuntimeError("ISOLATED_TEST_DATABASE_REQUIRED")
    return u


def admin_engine():
    u = test_url()
    if u.username != "memoryshield":
        raise RuntimeError("ADMIN_IDENTITY_REQUIRED")
    return create_engine(u, pool_pre_ping=True)


def verifier_engine():
    u = test_url()
    if not CREDENTIALS.is_file() or CREDENTIALS.stat().st_mode & 0o077:
        raise RuntimeError("VERIFIER_CREDENTIALS_NOT_PROTECTED")
    secret = json.loads(CREDENTIALS.read_text())
    if secret.get("role_name") != "memoryshield_verifier":
        raise RuntimeError("UNEXPECTED_VERIFIER_ROLE")
    return create_engine(
        u.set(username="memoryshield_verifier", password=secret["password"]),
        isolation_level="REPEATABLE READ",
        pool_pre_ping=True,
    )


def get_context(session: Session, job_id: str):
    job = session.get(RecoveryJob, job_id)
    if job is None or not isinstance(job.plan, dict):
        raise RuntimeError("RECOVERY_JOB_NOT_FOUND")
    workspace_id = job.plan.get("workspace_id")
    ws = session.get(MemoryWorkspace, workspace_id)
    if ws is None:
        raise RuntimeError("WORKSPACE_NOT_VISIBLE")
    if not job.candidate_generation_id:
        raise RuntimeError("CANDIDATE_NOT_CREATED")
    candidate = session.get(MemoryGeneration, job.candidate_generation_id)
    if candidate is None or candidate.workspace_id != ws.id:
        raise RuntimeError("CANDIDATE_CONTEXT_MISMATCH")
    return (
        WorkspaceContext(workspace_key=ws.workspace_key, workspace_id=ws.id),
        ws,
        job,
        candidate,
    )


def candidate_snapshot(session: Session, job_id: str):
    ctx, ws, job, candidate = get_context(session, job_id)
    RecoveryPlanner(session)._validate_candidate(job, ws)
    fingerprint = RecoveryVerificationService(session).fingerprint(
        ctx, job, candidate, ws
    )
    fixtures = list(
        session.scalars(
            select(RecoveryReplayFixture).where(
                RecoveryReplayFixture.workspace_id == ws.id,
                RecoveryReplayFixture.recovery_job_id == job.id,
            )
        ).all()
    )
    results = list(
        session.scalars(
            select(RecoveryReplayResult).where(
                RecoveryReplayResult.workspace_id == ws.id,
                RecoveryReplayResult.candidate_generation_id == candidate.id,
            )
        ).all()
    )
    preflight = assess_replay_preflight(
        workspace_id=ws.id,
        recovery_job_id=job.id,
        candidate_generation_id=candidate.id,
        candidate_fingerprint=fingerprint,
        fixtures=fixtures,
        results=results,
    )
    return ctx, ws, job, candidate, fingerprint, fixtures, results, preflight


def cmd_list(_):
    engine = admin_engine()
    try:
        with Session(engine) as session:
            rows = session.scalars(
                select(RecoveryJob).order_by(RecoveryJob.created_at.desc()).limit(15)
            ).all()
            print(f"Found {len(rows)} recent recovery jobs")
            for job in rows:
                fixture_count = session.scalar(
                    select(text("count(*)"))
                    .select_from(RecoveryReplayFixture)
                    .where(RecoveryReplayFixture.recovery_job_id == job.id)
                )
                print(
                    f"job={job.id} status={job.status} candidate={job.candidate_generation_id or 'NONE'} fixtures={fixture_count} requester={job.plan.get('created_by') if isinstance(job.plan, dict) else 'UNKNOWN'}"
                )
    finally:
        engine.dispose()


def cmd_inspect(args):
    engine = admin_engine()
    try:
        with Session(engine) as session:
            _ctx, ws, job, candidate, fingerprint, fixtures, results, preflight = (
                candidate_snapshot(session, args.job)
            )
            print(
                f"job={job.id} workspace={ws.workspace_key} revision={ws.revision} candidate={candidate.id}"
            )
            print(f"fingerprint={fingerprint} requester={job.plan.get('created_by')}")
            print(
                f"fixtures={len(fixtures)} results={len(results)} preflight_complete={preflight.complete}"
            )
            print("preflight_reasons=" + ",".join(preflight.reasons))
            print(
                "approval_rows="
                + str(
                    session.scalar(
                        text(
                            "SELECT count(*) FROM recovery_approvals_v2 WHERE recovery_job_id=:job"
                        ),
                        {"job": job.id},
                    )
                )
            )
    finally:
        engine.dispose()


def cmd_keygen(args):
    test_url()
    if not args.reviewer.strip():
        raise RuntimeError("NONEMPTY_REVIEWER_ID_REQUIRED")
    KEYDIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(KEYDIR, 0o700)
    if PRIVATE.exists() or TRUST.exists():
        raise RuntimeError("LOCAL_DEMO_KEY_EXISTS_REFUSING_OVERWRITE")
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    key_id = "demo-" + uuid.uuid4().hex
    fd = os.open(PRIVATE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
    registry = {
        "reviewer_id": args.reviewer,
        "key_id": key_id,
        "public_key_base64": base64.b64encode(public_raw).decode(),
        "demo_only": True,
    }
    fd = os.open(TRUST, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(registry, handle, indent=2)
    print(
        f"PASS: Local demo reviewer trust anchor created for {args.reviewer}, key_id={key_id}"
    )
    print(
        "WARNING: This does not authenticate a real external reviewer or confer production trust."
    )


def load_registry():
    if not TRUST.is_file() or TRUST.stat().st_mode & 0o077:
        raise RuntimeError("TRUSTED_PUBLIC_REGISTRY_NOT_PROTECTED")
    data = json.loads(TRUST.read_text())
    if data.get("demo_only") is not True:
        raise RuntimeError("EXPECTED_LOCAL_TEST_REGISTRY")
    return data


def cmd_approve(args):
    if not args.reviewed:
        raise RuntimeError("EXPLICIT_REVIEW_CONFIRMATION_REQUIRED")
    registry = load_registry()
    if not PRIVATE.is_file() or PRIVATE.stat().st_mode & 0o077:
        raise RuntimeError("PRIVATE_SIGNING_KEY_UNAVAILABLE_OR_UNSAFE")
    engine = admin_engine()
    try:
        with Session(engine) as session:
            _ctx, ws, job, candidate, fingerprint, fixtures, results, preflight = (
                candidate_snapshot(session, args.job)
            )
            if not preflight.complete:
                raise RuntimeError(
                    "REPLAY_PREFLIGHT_FAILED: " + ",".join(preflight.reasons)
                )
            requester = job.plan.get("created_by")
            if not requester or requester == registry["reviewer_id"]:
                raise RuntimeError("MISSING_REQUESTER_OR_SELF_APPROVAL")
            if session.scalar(
                text(
                    "SELECT count(*) FROM recovery_approvals_v2 WHERE recovery_job_id=:job"
                ),
                {"job": job.id},
            ):
                raise RuntimeError("APPROVAL_ALREADY_EXISTS")
            private = Ed25519PrivateKey.from_private_bytes(PRIVATE.read_bytes())
            pub = private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if not secrets.compare_digest(
                base64.b64encode(pub).decode(), registry["public_key_base64"]
            ):
                raise RuntimeError("KEY_DOES_NOT_MATCH_TRUST_ANCHOR")
            now = datetime.now(UTC)
            approval = RecoveryApprovalV2(
                approval_id=str(uuid.uuid4()),
                workspace_id=ws.id,
                recovery_job_id=job.id,
                candidate_generation_id=candidate.id,
                workspace_revision=ws.revision,
                candidate_fingerprint=fingerprint,
                evidence_manifest=evidence_manifest(fixtures, results),
                requester_id=requester,
                reviewer_id=registry["reviewer_id"],
                key_id=registry["key_id"],
                issued_at=now.isoformat(),
                expires_at=(now + timedelta(hours=2)).isoformat(),
                decision="approved",
                signature="",
            )
            approval = replace(
                approval,
                signature=base64.b64encode(
                    private.sign(approval_message_v2(approval))
                ).decode(),
            )
            # Persist the exact signed bytes; do not mutate any recovery status or memory.
            session.execute(
                text("""
                INSERT INTO recovery_approvals_v2
                  (id,workspace_id,recovery_job_id,candidate_generation_id,workspace_revision,
                   candidate_fingerprint,evidence_manifest,requester_id,reviewer_id,key_id,
                   issued_at,expires_at,decision,signature)
                VALUES (:approval_id,:workspace_id,:recovery_job_id,:candidate_generation_id,:workspace_revision,
                   :candidate_fingerprint,CAST(:evidence_manifest AS json),:requester_id,:reviewer_id,:key_id,
                   :issued_at,:expires_at,:decision,:signature)
            """),
                {
                    **approval.__dict__,
                    "evidence_manifest": json.dumps(
                        approval.evidence_manifest, sort_keys=True
                    ),
                },
            )
            session.commit()
            print(
                f"PASS: signed V2 approval persisted for job={job.id} approval={approval.approval_id}"
            )
    finally:
        engine.dispose()


def cmd_verify(args):
    registry = load_registry()
    # Verifier uses public key only; never loads the private key.
    pub = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(registry["public_key_base64"], validate=True)
    )
    engine = verifier_engine()
    try:
        with Session(engine) as session:
            validate_privileged_connection(
                session, expected_role="memoryshield_verifier"
            )
            ctx, _ws, _job, _candidate = get_context(session, args.job)
            service = AuthoritativeVerificationService(
                session,
                public_keys={registry["key_id"]: pub},
                authorized_reviewers={registry["reviewer_id"]},
                reviewer_key_bindings={registry["reviewer_id"]: {registry["key_id"]}},
            )
            run = service.verify(ctx, args.job)
            run_id, decision, results = run.id, run.decision, run.results
            session.commit()
            print(
                f"PERSISTED: id={run_id} decision={decision} failure_codes={results.get('failure_codes')}"
            )
            if decision != "passed":
                raise RuntimeError("AUTHORITATIVE_VERIFICATION_FAILED")
            print(
                "PASS: restricted independent verifier persisted authoritative PASS; no activation performed"
            )
    finally:
        engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("list").set_defaults(func=cmd_list)
    p = subs.add_parser("inspect")
    p.add_argument("--job", required=True)
    p.set_defaults(func=cmd_inspect)
    p = subs.add_parser("keygen")
    p.add_argument("--reviewer", required=True)
    p.set_defaults(func=cmd_keygen)
    p = subs.add_parser("approve")
    p.add_argument("--job", required=True)
    p.add_argument("--reviewed", action="store_true")
    p.set_defaults(func=cmd_approve)
    p = subs.add_parser("verify")
    p.add_argument("--job", required=True)
    p.set_defaults(func=cmd_verify)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
