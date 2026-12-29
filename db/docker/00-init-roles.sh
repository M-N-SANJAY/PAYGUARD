#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$PAYGUARD_DB_APP_PASSWORD" \
  -v writer_pw="$PAYGUARD_DB_AUDIT_WRITER_PASSWORD" \
  -v verifier_pw="$PAYGUARD_DB_AUDIT_VERIFIER_PASSWORD" <<'EOSQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payguard_app') THEN
        CREATE ROLE payguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payguard_audit_writer') THEN
        CREATE ROLE payguard_audit_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payguard_audit_verifier') THEN
        CREATE ROLE payguard_audit_verifier LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

ALTER ROLE payguard_app WITH LOGIN PASSWORD :'app_pw';
ALTER ROLE payguard_audit_writer WITH LOGIN PASSWORD :'writer_pw';
ALTER ROLE payguard_audit_verifier WITH LOGIN PASSWORD :'verifier_pw';
EOSQL
