-- 0003_missions_attempts_permits_audit.down.sql

DROP FUNCTION IF EXISTS payguard_append_audit_event(
    UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, JSONB, TEXT[], BYTEA, BYTEA
);
DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
DROP FUNCTION IF EXISTS prevent_audit_events_mutation();
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS permits;
DROP TABLE IF EXISTS consumed_ap2_mandates;
DROP TABLE IF EXISTS payment_attempts;
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS mission_versions;
DROP TABLE IF EXISTS missions;
