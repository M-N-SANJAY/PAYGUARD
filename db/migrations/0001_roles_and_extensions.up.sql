-- 0001_roles_and_extensions.up.sql
-- Least-privilege KYNEX database roles isolated from any external/Tazama database.
-- Passwords are set externally by Docker init script or migrator role setup, never committed here.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kynex_app') THEN
        CREATE ROLE kynex_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kynex_audit_writer') THEN
        CREATE ROLE kynex_audit_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kynex_audit_verifier') THEN
        CREATE ROLE kynex_audit_verifier LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO kynex_app, kynex_audit_writer, kynex_audit_verifier;
