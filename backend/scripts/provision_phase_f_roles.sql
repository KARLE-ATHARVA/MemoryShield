-- Run once as a PostgreSQL cluster administrator, outside Alembic.
-- Never run this using the MemoryShield application login.
--
-- The application login must be NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
-- NOREPLICATION, and must not own protected tables.  Supply login passwords
-- through the deployment secret manager; they intentionally do not appear here.

CREATE ROLE memoryshield_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE ROLE memoryshield_recovery_service NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

-- Create separate LOGIN roles in the secret-management/deployment layer and
-- grant exactly one group role to each.  Example (password omitted):
-- CREATE ROLE memoryshield_api LOGIN ... IN ROLE memoryshield_app;
-- CREATE ROLE memoryshield_recovery LOGIN ... IN ROLE memoryshield_recovery_service;

REVOKE ALL ON recovery_verification_runs, recovery_reports FROM PUBLIC;
REVOKE ALL ON recovery_verification_runs, recovery_reports FROM memoryshield_app;
GRANT SELECT ON recovery_verification_runs, recovery_reports TO memoryshield_app;

-- Only the independently deployed recovery verifier receives write access to
-- authoritative Phase F evidence. It must use a distinct DATABASE URL and
-- cannot be assumed by the API login (NOINHERIT plus no membership grant).
GRANT SELECT, INSERT, UPDATE ON recovery_verification_runs, recovery_reports
  TO memoryshield_recovery_service;

-- The recovery service needs the transactional activation writes; the ordinary
-- application role deliberately does not receive these write grants.
REVOKE UPDATE (active_generation_id, revision) ON memory_workspaces FROM memoryshield_app;
REVOKE UPDATE (state) ON memory_generations FROM memoryshield_app;
REVOKE UPDATE (status) ON recovery_jobs FROM memoryshield_app;
GRANT UPDATE (active_generation_id, revision) ON memory_workspaces TO memoryshield_recovery_service;
GRANT UPDATE (state) ON memory_generations TO memoryshield_recovery_service;
GRANT UPDATE (status) ON recovery_jobs TO memoryshield_recovery_service;

-- Verify after provisioning. Any true result for the API login is a hard stop.
-- SELECT rolname, rolsuper, rolcreaterole, rolcreatedb FROM pg_roles
-- WHERE rolname IN ('memoryshield_api', 'memoryshield_recovery');
