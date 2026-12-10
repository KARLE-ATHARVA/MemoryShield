# MemoryShield C8 implementation package — VERIFY BEFORE APPLYING

This package was built against `MemoryShield_C8_Source.zip` provided December 9.
It is **not** a complete or locally database-validated C8 deployment.

## What the package provides
- A versioned Ed25519 V2 approval signed over workspace, job, exact candidate,
  workspace revision, candidate fingerprint, and the sorted canonical digests
  of each fixture and replay result.
- A separate fail-closed authoritative verifier service, designed to run only
  under a restricted `memoryshield_verifier` identity with REPEATABLE READ or
  SERIALIZABLE transaction isolation and a separately trusted reviewer registry.
- One additive Alembic migration (`f5c8a0000001`) for V2 approval/revocation
  evidence with immutability triggers and verifier read-only RLS policies.
- A local-test-only verifier role provisioning script requiring valid authorized
  administrator access; no automatic migration, no password resets.
- Nine passing unit tests for the cryptographic manifest-binding foundation.

## Not yet implemented/validated
- No independent reviewer signing/approval-issuance process or public-key
  registration workflow is included. There is deliberately NO auto-generated
  trusted signer and NO default trusted key.
- No end-to-end positive persisted PASS run has been executed on the user's DB.
- No live verifier-role acceptance/privilege/impersonation tests have run.
- No API endpoint, job scheduling, or reporting integration is supplied.
- The existing `RecoveryVerificationService.verify()` and `.activate()` remain
  unchanged and fail closed. The new service must be deliberately integrated.
- The C8 code cannot be declared complete until these gaps are closed.

## Safe review/apply sequence
1. Back up your repository working tree and inspect all six package files.
2. Confirm the actual Alembic head is still `f5c6j0000001`; stop if advanced.
3. Copy the new files to the matching paths inside `backend/` (do not replace
   any existing files; stop if any path already exists).
4. Run `ruff check`, `ruff format --check`, `python -m compileall -q`, then
   `python -m pytest -q tests` from `backend/`.
5. Only on your isolated local PostgreSQL instance, after checking the migration,
   run `alembic upgrade head`. Verify `alembic current`.
6. Only after reviewing provisioning scope and verifying your authorized admin
   credential and dedicated local instance, run
   `python -m scripts.provision_phase_f_verifier` **once**.
7. Never add verifier DB credentials to the ordinary API process. Run the
   verifier in a separate trusted execution boundary with a trusted key registry.
8. Implement signer issuance, verifier integration, DB authority tests, and a
   real persisted PASS/FAIL end-to-end test before starting F6 activation.

**Safety:** Existing Ed25519 V1 approvals must never be upgraded implicitly to
V2. Test-only signing keys must never be claimed as independently authorized
production reviewer keys. No recovery activation is introduced by this patch.
