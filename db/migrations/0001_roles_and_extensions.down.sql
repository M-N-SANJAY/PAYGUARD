-- 0001_roles_and_extensions.down.sql
-- Revoke schema grants cleanly without dropping cluster-wide roles that may own sessions.

REVOKE USAGE ON SCHEMA public FROM payguard_app, payguard_audit_writer, payguard_audit_verifier;
