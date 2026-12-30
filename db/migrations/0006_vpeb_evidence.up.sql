-- 0006_vpeb_evidence.up.sql
-- Verifiable Payment Evidence Bundle (VPEB) v1 append-only persistence.
-- Stores immutable Rust authorization-time evidence snapshots and strictly ordered,
-- hash-chained lifecycle events with deduplication and least-privilege grants.

CREATE TABLE payment_evidence_snapshots (
    attempt_id UUID PRIMARY KEY REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    bundle_id VARCHAR(64) NOT NULL UNIQUE,
    tx_id VARCHAR(128) NOT NULL UNIQUE,
    permit_id VARCHAR(64) UNIQUE,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    mission_id VARCHAR(64) NOT NULL,
    mission_version BIGINT NOT NULL,
    agent_id VARCHAR(64) NOT NULL,
    merchant_id VARCHAR(64) NOT NULL,
    schema_version VARCHAR(32) NOT NULL DEFAULT 'payguard.vpeb.v1',
    snapshot_json JSONB NOT NULL,
    canonical_snapshot_bytes BYTEA NOT NULL,
    snapshot_sha256 BYTEA NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX payment_evidence_snapshots_owner_idx
    ON payment_evidence_snapshots(owner_user_id, created_at DESC);
CREATE INDEX payment_evidence_snapshots_permit_idx
    ON payment_evidence_snapshots(permit_id);
CREATE INDEX payment_evidence_snapshots_mission_idx
    ON payment_evidence_snapshots(mission_id, created_at DESC);

CREATE TABLE payment_evidence_events (
    event_id UUID PRIMARY KEY,
    attempt_id UUID NOT NULL REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    tx_id VARCHAR(128) NOT NULL,
    permit_id VARCHAR(64),
    sequence_no BIGINT NOT NULL CHECK (sequence_no >= 1),
    dedup_key VARCHAR(255) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_source VARCHAR(64) NOT NULL,
    payload_json JSONB NOT NULL,
    canonical_event_bytes BYTEA NOT NULL,
    prev_event_hash VARCHAR(64) NOT NULL CHECK (char_length(prev_event_hash) = 64),
    event_hash VARCHAR(64) NOT NULL CHECK (char_length(event_hash) = 64),
    UNIQUE (attempt_id, sequence_no),
    UNIQUE (attempt_id, dedup_key)
);

CREATE INDEX payment_evidence_events_attempt_seq_idx
    ON payment_evidence_events(attempt_id, sequence_no ASC);
CREATE INDEX payment_evidence_events_permit_seq_idx
    ON payment_evidence_events(permit_id, sequence_no ASC);

CREATE OR REPLACE FUNCTION prevent_vpeb_evidence_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'VPEB evidence tables are strictly append-only';
END;
$$;

CREATE TRIGGER trg_payment_evidence_snapshots_immutable
    BEFORE UPDATE OR DELETE ON payment_evidence_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION prevent_vpeb_evidence_mutation();

CREATE TRIGGER trg_payment_evidence_events_immutable
    BEFORE UPDATE OR DELETE ON payment_evidence_events
    FOR EACH ROW
    EXECUTE FUNCTION prevent_vpeb_evidence_mutation();

-- Strict least-privilege grants
REVOKE ALL ON TABLE payment_evidence_snapshots, payment_evidence_events
    FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;

GRANT SELECT, INSERT ON payment_evidence_snapshots, payment_evidence_events TO payguard_app;
GRANT SELECT ON payment_evidence_snapshots, payment_evidence_events TO payguard_audit_verifier;
