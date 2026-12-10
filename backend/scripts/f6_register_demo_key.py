"""Register the already-validated C8 demonstration reviewer key in test DB.

This is a one-time, administrator-only operation and does not infer real-world
reviewer identity. It checks the approval signature before recording the anchor.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.recovery.approval_v2 import RecoveryApprovalV2, approval_message_v2

TRUST = Path.home() / '.config' / 'memoryshield' / 'c8_local_demo' / 'trusted_public.json'


def main() -> None:
    if os.environ.get('ENVIRONMENT') != 'test':
        raise RuntimeError('TEST_ONLY')
    url = make_url(os.environ['TEST_DATABASE_URL'])
    if (url.database, url.host, url.port, url.username) not in {
        ('memoryshield_test', 'localhost', 5434, 'memoryshield'),
        ('memoryshield_test', '127.0.0.1', 5434, 'memoryshield'),
    }:
        raise RuntimeError('ISOLATED_ADMIN_REQUIRED')
    if not TRUST.is_file() or TRUST.stat().st_mode & 0o077:
        raise RuntimeError('PROTECTED_C8_TRUST_ANCHOR_REQUIRED')
    registry = json.loads(TRUST.read_text())
    if registry.get('demo_only') is not True:
        raise RuntimeError('EXPECTED_DEMO_REVIEWER')
    public_b64 = registry['public_key_base64']
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True))
    key_id, reviewer = registry['key_id'], registry['reviewer_id']
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            assert conn.scalar(text('SELECT current_database()')) == 'memoryshield_test'
            assert conn.scalar(text('SELECT current_user')) == 'memoryshield'
            assert conn.scalar(text("SELECT to_regclass('public.memoryshield_f6_trusted_reviewer_keys') IS NOT NULL")), 'F6 migration required'
            rows = conn.execute(text('''
                SELECT a.id, a.workspace_id, a.recovery_job_id,
                  a.candidate_generation_id, a.workspace_revision,
                  a.candidate_fingerprint, a.evidence_manifest, a.requester_id,
                  a.reviewer_id, a.key_id, a.issued_at, a.expires_at,
                  a.decision, a.signature
                FROM public.recovery_approvals_v2 a
                JOIN public.recovery_verification_runs v ON
                  v.recovery_job_id=a.recovery_job_id
                WHERE a.key_id=:key AND a.reviewer_id=:reviewer
                  AND v.decision='passed'
                  AND v.policy_version='phase-f-authoritative-v2'
                  AND (v.results::jsonb->'approval_ids') @> jsonb_build_array(a.id)
                ORDER BY v.created_at DESC LIMIT 1
            '''), {'key': key_id, 'reviewer': reviewer}).mappings().all()
            if len(rows) != 1:
                raise RuntimeError('NO_MATCHING_AUTHORITATIVE_C8_PASS')
            r=rows[0]
            approval=RecoveryApprovalV2(
                approval_id=r['id'], workspace_id=r['workspace_id'],
                recovery_job_id=r['recovery_job_id'],
                candidate_generation_id=r['candidate_generation_id'],
                workspace_revision=r['workspace_revision'],
                candidate_fingerprint=r['candidate_fingerprint'],
                evidence_manifest=r['evidence_manifest'], requester_id=r['requester_id'],
                reviewer_id=r['reviewer_id'], key_id=r['key_id'],
                issued_at=r['issued_at'], expires_at=r['expires_at'],
                decision=r['decision'], signature=r['signature'],
            )
            public.verify(base64.b64decode(approval.signature, validate=True), approval_message_v2(approval))
            existing = conn.execute(text('''
              SELECT reviewer_id, public_key_base64 FROM public.memoryshield_f6_trusted_reviewer_keys
              WHERE key_id=:key
            '''), {'key': key_id}).first()
            if existing:
                if tuple(existing) != (reviewer, public_b64):
                    raise RuntimeError('TRUST_ANCHOR_CONFLICT')
                print('PASS: Matching reviewer key already trusted; no change')
            else:
                conn.execute(text('''
                    INSERT INTO public.memoryshield_f6_trusted_reviewer_keys
                    (key_id, reviewer_id, public_key_base64)
                    VALUES (:key, :reviewer, :public_key)
                '''), {'key': key_id, 'reviewer': reviewer, 'public_key': public_b64})
                print('PASS: Previously C8-verified demo reviewer key registered (append-only)')
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
