-- 0005_batch3_tazama_risk_and_arena.up.sql
-- Batch 3: Tazama v4.0.0 risk evaluation persistence, post-payment ISO 20022 feedback tracking,
-- payment_attempts risk linkage, and Attack Arena run persistence.

-- 1. Durable Tazama risk evaluation evidence (bound to exact attempt/tx with replay protection)
CREATE TABLE risk_evaluations (
    evaluation_id UUID PRIMARY KEY,
    attempt_id UUID REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    tx_id VARCHAR(128) NOT NULL,
    mission_id VARCHAR(64),
    tazama_evaluation_id VARCHAR(128) UNIQUE,
    tazama_msg_id VARCHAR(128),
    end_to_end_id VARCHAR(128),
    tenant_id VARCHAR(64) NOT NULL DEFAULT 'DEFAULT',
    policy_version VARCHAR(64) NOT NULL,
    provider_name VARCHAR(32) NOT NULL DEFAULT 'tazama-v4.0.0',
    verdict VARCHAR(24) NOT NULL CHECK (verdict IN ('CLEAR', 'ASK_USER', 'BLOCK', 'ERROR')),
    tazama_status VARCHAR(32),
    typology_score NUMERIC(12,2),
    alert_threshold NUMERIC(12,2),
    interdiction_threshold NUMERIC(12,2),
    reason_codes TEXT[] NOT NULL DEFAULT '{}',
    evidence_digest_sha256 BYTEA CHECK (evidence_digest_sha256 IS NULL OR octet_length(evidence_digest_sha256) = 32),
    evidence_json JSONB,
    latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    evaluated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX risk_evaluations_tx_idx ON risk_evaluations(tx_id);
CREATE INDEX risk_evaluations_attempt_idx ON risk_evaluations(attempt_id);
CREATE INDEX risk_evaluations_mission_idx ON risk_evaluations(mission_id, evaluated_at);

-- 2. Post-payment ISO 20022 pacs.002.001.12 feedback delivery log
CREATE TABLE risk_feedback_events (
    feedback_id UUID PRIMARY KEY,
    attempt_id UUID NOT NULL REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    tx_id VARCHAR(128) NOT NULL,
    payment_stage VARCHAR(32) NOT NULL CHECK (payment_stage IN (
        'PROVIDER_AUTHORIZED', 'CAPTURED', 'DECLINED', 'UNKNOWN', 'SETTLED'
    )),
    iso_tx_sts VARCHAR(16) NOT NULL CHECK (iso_tx_sts IN ('ACSP', 'ACCC', 'RJCT', 'PDNG')),
    tazama_msg_id VARCHAR(128) NOT NULL,
    end_to_end_id VARCHAR(128) NOT NULL,
    delivered BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX risk_feedback_attempt_idx ON risk_feedback_events(attempt_id, sent_at);
CREATE INDEX risk_feedback_tx_idx ON risk_feedback_events(tx_id);

-- 3. Link payment_attempts to the risk evaluation that informed authorization
ALTER TABLE payment_attempts
    ADD COLUMN risk_verdict VARCHAR(24) CHECK (risk_verdict IS NULL OR risk_verdict IN ('CLEAR', 'ASK_USER', 'BLOCK', 'ERROR')),
    ADD COLUMN risk_evaluation_id UUID REFERENCES risk_evaluations(evaluation_id) ON DELETE RESTRICT;

-- 4. Attack Arena execution history & scorecards
CREATE TABLE attack_arena_runs (
    run_id UUID PRIMARY KEY,
    mode VARCHAR(32) NOT NULL CHECK (mode IN ('PROTECTION_ON', 'PROTECTION_OFF_SIMULATED')),
    category VARCHAR(64),
    scenario_filter VARCHAR(128),
    total_scenarios INTEGER NOT NULL CHECK (total_scenarios >= 0),
    blocked_count INTEGER NOT NULL CHECK (blocked_count >= 0),
    detected_count INTEGER NOT NULL CHECK (detected_count >= 0),
    failed_count INTEGER NOT NULL CHECK (failed_count >= 0),
    inconclusive_count INTEGER NOT NULL CHECK (inconclusive_count >= 0),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    results_json JSONB NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX attack_arena_runs_started_idx ON attack_arena_runs(started_at DESC);

-- Strict least-privilege grants
REVOKE ALL ON TABLE risk_evaluations, risk_feedback_events, attack_arena_runs
    FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;

GRANT SELECT, INSERT, UPDATE ON risk_evaluations, risk_feedback_events, attack_arena_runs TO payguard_app;
GRANT SELECT ON risk_evaluations, risk_feedback_events, attack_arena_runs TO payguard_audit_verifier;
