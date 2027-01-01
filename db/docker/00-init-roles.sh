#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$KYNEX_DB_APP_PASSWORD" \
  -v writer_pw="$KYNEX_DB_AUDIT_WRITER_PASSWORD" \
  -v verifier_pw="$KYNEX_DB_AUDIT_VERIFIER_PASSWORD" <<'EOSQL'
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

ALTER ROLE kynex_app WITH LOGIN PASSWORD :'app_pw';
ALTER ROLE kynex_audit_writer WITH LOGIN PASSWORD :'writer_pw';
ALTER ROLE kynex_audit_verifier WITH LOGIN PASSWORD :'verifier_pw';
EOSQL
