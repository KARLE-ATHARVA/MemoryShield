# MemoryShield F6 atomic activation — candidate patch

**Do not apply yet without reviewing the migration, particularly the database's existing triggers and grants.** This bundle is source-compatible draft code, not a verified end-to-end F6 completion. Never change `memoryshield_test` to development/production DB when trying it.

- `f6c8a0000002`: adds a restricted `SECURITY DEFINER` operation that serializes the workspace pointer and recovery status with a durable C8 V2 `passed` verification. It retains the candidate freeze outside activation.
- `provision_phase_f_activator.py`: creates a login with function EXECUTE only; creates no direct memory UPDATE privilege.

## IMPORTANT acceptance gaps before invoking

The SQL function **does not independently verify Ed25519 signatures** or rerun behavioral replay. The caller **must independently reverify** signature/trusted key revocation/evidence integrity immediately before activation in the same transaction or equivalent authoritative process. In addition, stored procedures and trigger behavior need actual DB integration tests, rollback and race tests. Do not expose or run activation in a public API at this stage.

Additional DB hardening recommended before accepting this migration: reject concurrent C8 revocations during activation, verify `search_path` resolution, restrict function ownership to a non-login dedicated role, and bind the activation to a separately authenticated independent caller.
