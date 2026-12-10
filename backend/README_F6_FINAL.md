F6 Trust-Bound Candidate (2026-12-09)
====================================

This is a TEST-ONLY, UNAPPLIED F6 migration update. The previous hardened
candidate was statically checked; this version adds an append-only DB-backed
reviewer trust registry and reviewer-key revocation ledger. Activation checks
both approval and reviewer key revocation inside the same serializable-by-lock
READ COMMITTED transaction and binds the reviewer ID to a trusted key ID.

It still does not perform Ed25519 in SQL. The separate C8 verifier is the
cryptographic authority and stores an immutable PASS; activation requires that
exact PASS and rechecks immutable approval metadata and trust/revocation state.

IMPORTANT LIMITATIONS:
- No live PostgreSQL migration/activation test was possible in this environment.
- This implementation is NOT production-ready or an externally authenticated
  reviewer system. Local test credentials and demo reviewer are NOT production trust.
- Do not run the activator provisioner or activate memory until the exact
  migration and role ownership are accepted in the isolated test database.
- Test signed approver expiry: the C8 demo approval lasts only 2 hours.

Package content:
- migrations/versions/f6c8a0000002_atomic_recovery_activation.py
- scripts/provision_phase_f_activator.py (same as prior package)
- scripts/f6_register_demo_key.py (register already-signed + C8 verified demo key)
- tests/test_f6_migration_contract.py (static contract only)

Never overwrite a previously applied Alembic migration. Existing database
must still be at f5c8a0000001 before replacing the F6 migration file.
