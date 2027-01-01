-- 0001_roles_and_extensions.down.sql
-- Revoke schema grants cleanly without dropping cluster-wide roles that may own sessions.

REVOKE USAGE ON SCHEMA public FROM kynex_app, kynex_audit_writer, kynex_audit_verifier;
