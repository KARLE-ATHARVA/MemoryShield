# Phase F: behavioral verification and safe activation

Phase F introduces a reviewer-only recovery boundary for an already approved
Phase E candidate.  Verification never changes `active_generation_id`.

## Sequence

1. `POST /api/recovery/plans/{job_id}/verify?workspace_key=...` creates an
   append-only `RecoveryVerificationRun`.
2. Verification validates the Phase E approval, candidate/workspace ownership,
   canonical membership digest, trusted and eligible candidate evidence,
   excluded suspect versions, preserved unaffected versions, and recorded
   contaminated retrieval history. Missing replay history is
   `insufficient_evidence`, never a pass.
3. `POST /api/recovery/plans/{job_id}/activate` accepts only a server-persisted
   verification ID and an authenticated reviewer. It locks workspace, job, run,
   and candidate, re-computes the SHA-256 canonical-JSON fingerprint, then
   atomically retires the old generation, activates the candidate, advances the
   workspace revision, completes the job, and writes audit/report evidence.
4. `GET /api/recovery/plans/{job_id}/verification` and `/report` expose
   workspace-scoped durable results.

Candidate retrieval in the verifier uses the candidate ID directly and never
falls back to active memory.  There is no vector index in this implementation;
therefore no vector-freshness success is claimed.

## Fingerprint

The fingerprint is SHA-256 over compact, sorted-key JSON. Inputs include policy
version, workspace ID/revision/active generation, immutable recovery plan,
candidate digest, and ordered claim/version/source trust and visibility state.
A source-trust change, membership change, plan change, workspace revision, or
active-generation change invalidates it at activation time.

## Reproduction

Use only the isolated test database:

```sh
cd backend
set -a; source ../.env; set +a
export DATABASE_URL="postgresql+psycopg://memoryshield:${POSTGRES_PASSWORD}@localhost:5434/memoryshield_test"
export TEST_DATABASE_URL="$DATABASE_URL" ENVIRONMENT=test
.venv/bin/alembic upgrade head
.venv/bin/python -m pytest tests/ -q
.venv/bin/ruff check app tests scripts migrations
.venv/bin/ruff format --check app tests scripts migrations
```

The deterministic checks are authoritative. Granite/Ollama output remains
observational only and is not used to pass verification.

## Boundaries and limitations

The project currently uses prototype reviewer authentication; Phase F does not
claim enterprise IAM. Derived-artifact regeneration and durable audit storage
during a database outage remain unsupported and block a safe claim of complete
artifact recovery. PostgreSQL rejects direct recovery-candidate state changes
without a persisted passed verification, but a database principal with broad
table-write privileges remains a deployment concern: production must restrict
direct table writes and expose only the reviewed application/service boundary.

### Required PostgreSQL deployment boundary

The supplied local container is intentionally **not** a valid Phase F security
deployment: its `memoryshield` login is a superuser. A superuser can bypass any
grant, trigger, RLS policy, or `SECURITY DEFINER` boundary. Before enabling the
verify/activate endpoints, a DBA must provision distinct non-superuser API and
recovery-service logins following
[`backend/scripts/provision_phase_f_roles.sql`](backend/scripts/provision_phase_f_roles.sql).
The API login receives read-only access to authoritative verification/report
tables; only the separately deployed recovery verifier receives their writes
and the narrowly necessary activation updates. Credentials must be delivered
by the deployment secret manager, never committed to `.env` or migrations.

Until that deployment is in place and tested with restricted login credentials,
Phase F remains blocked and the local `memoryshield_test` superuser setup must
not be used as evidence of direct-SQL-bypass resistance.
