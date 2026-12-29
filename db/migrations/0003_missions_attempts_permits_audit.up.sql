-- 0003_missions_attempts_permits_audit.up.sql
-- Authoritative payment enforcement tables (integer paise only), append-only audit log,
-- immutability trigger, SECURITY DEFINER audit-append function, and strict least-privilege grants.

CREATE TABLE missions (
    mission_id VARCHAR(64) PRIMARY KEY,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    purpose TEXT NOT NULL,
    current_version BIGINT NOT NULL DEFAULT 1 CHECK (current_version >= 1),
    status VARCHAR(24) NOT NULL CHECK (status IN ('DRAFT', 'ACTIVE', 'PAUSED', 'USED_UP', 'EXPIRED', 'REVOKED')),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    max_item_price_paise BIGINT NOT NULL CHECK (max_item_price_paise > 0),
    max_total_paise BIGINT NOT NULL CHECK (max_total_paise > 0),
    spent_paise BIGINT NOT NULL DEFAULT 0 CHECK (spent_paise >= 0),
    held_paise BIGINT NOT NULL DEFAULT 0 CHECK (held_paise >= 0),
    max_qty_per_tx INTEGER NOT NULL CHECK (max_qty_per_tx > 0),
    max_total_qty INTEGER NOT NULL CHECK (max_total_qty > 0),
    qty_bought INTEGER NOT NULL DEFAULT 0 CHECK (qty_bought >= 0),
    qty_held INTEGER NOT NULL DEFAULT 0 CHECK (qty_held >= 0),
    verified_merchants_only BOOLEAN NOT NULL DEFAULT TRUE,
    first_time_merchant_requires_approval BOOLEAN NOT NULL DEFAULT TRUE,
    max_price_drift_bps INTEGER NOT NULL DEFAULT 300 CHECK (max_price_drift_bps >= 0 AND max_price_drift_bps <= 10000),
    fee_policy VARCHAR(48) NOT NULL,
    velocity_window_secs INTEGER NOT NULL CHECK (velocity_window_secs > 0),
    velocity_ask_after INTEGER NOT NULL CHECK (velocity_ask_after > 0),
    velocity_block_after INTEGER NOT NULL CHECK (velocity_block_after >= velocity_ask_after),
    valid_from TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    permit_ttl_secs INTEGER NOT NULL CHECK (permit_ttl_secs > 0),
    require_ap2_evidence BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (spent_paise + held_paise <= max_total_paise),
    CHECK (qty_bought + qty_held <= max_total_qty),
    CHECK (expires_at > valid_from)
);

CREATE INDEX missions_owner_idx ON missions(owner_user_id);
CREATE INDEX missions_agent_status_idx ON missions(agent_id, status);

CREATE TABLE mission_versions (
    mission_id VARCHAR(64) NOT NULL REFERENCES missions(mission_id) ON DELETE RESTRICT,
    version BIGINT NOT NULL CHECK (version >= 1),
    canonical_mission_json JSONB NOT NULL,
    canonical_digest_sha256 BYTEA NOT NULL CHECK (octet_length(canonical_digest_sha256) = 32),
    approval_hmac BYTEA CHECK (approval_hmac IS NULL OR octet_length(approval_hmac) = 32),
    approval_key_id VARCHAR(64),
    approved_by_user_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    approved_by_session_id UUID REFERENCES sessions(id) ON DELETE RESTRICT,
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (mission_id, version)
);

CREATE TABLE approvals (
    approval_id VARCHAR(64) PRIMARY KEY,
    mission_id VARCHAR(64) NOT NULL,
    mission_version BIGINT NOT NULL,
    tx_id VARCHAR(128) NOT NULL,
    approved_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    checkout_hash TEXT NOT NULL,
    merchant_id VARCHAR(64) NOT NULL,
    payee_id VARCHAR(64) NOT NULL,
    amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    canonical_digest_sha256 BYTEA NOT NULL CHECK (octet_length(canonical_digest_sha256) = 32),
    hmac_tag BYTEA NOT NULL CHECK (octet_length(hmac_tag) = 32),
    signing_key_id VARCHAR(64) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    voided_at TIMESTAMPTZ,
    CHECK (expires_at > issued_at),
    FOREIGN KEY (mission_id, mission_version) REFERENCES mission_versions(mission_id, version) ON DELETE RESTRICT
);

CREATE INDEX approvals_mission_tx_idx ON approvals(mission_id, tx_id);

CREATE TABLE payment_attempts (
    attempt_id UUID PRIMARY KEY,
    tx_id VARCHAR(128) NOT NULL UNIQUE,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    idempotency_key VARCHAR(128) NOT NULL,
    request_fingerprint_sha256 BYTEA NOT NULL CHECK (octet_length(request_fingerprint_sha256) = 32),
    mission_id VARCHAR(64) NOT NULL,
    mission_version BIGINT NOT NULL,
    merchant_id VARCHAR(64) NOT NULL,
    payee_id VARCHAR(64) NOT NULL,
    order_id VARCHAR(128),
    checkout_hash TEXT NOT NULL,
    amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    decision VARCHAR(16) NOT NULL CHECK (decision IN ('ALLOW', 'ASK_USER', 'BLOCK')),
    state VARCHAR(24) NOT NULL CHECK (state IN ('RECEIVED', 'BLOCKED', 'ASK_USER', 'HELD', 'SENT', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
    reason_codes TEXT[] NOT NULL DEFAULT '{}',
    ap2_closed_leaf_hash TEXT,
    provider_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, idempotency_key),
    FOREIGN KEY (mission_id, mission_version) REFERENCES mission_versions(mission_id, version) ON DELETE RESTRICT
);

CREATE INDEX payment_attempts_mission_state_idx ON payment_attempts(mission_id, state);

CREATE TABLE consumed_ap2_mandates (
    closed_payment_leaf_hash TEXT PRIMARY KEY,
    attempt_id UUID NOT NULL REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE permits (
    permit_id VARCHAR(64) PRIMARY KEY,
    attempt_id UUID NOT NULL UNIQUE REFERENCES payment_attempts(attempt_id) ON DELETE RESTRICT,
    tx_id VARCHAR(128) NOT NULL UNIQUE,
    mission_id VARCHAR(64) NOT NULL,
    mission_version BIGINT NOT NULL,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id) ON DELETE RESTRICT,
    merchant_id VARCHAR(64) NOT NULL,
    payee_id VARCHAR(64) NOT NULL,
    authorized_amount_paise BIGINT NOT NULL CHECK (authorized_amount_paise > 0),
    authorized_quantity INTEGER NOT NULL CHECK (authorized_quantity > 0),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    checkout_hash TEXT NOT NULL,
    canonical_digest_sha256 BYTEA NOT NULL CHECK (octet_length(canonical_digest_sha256) = 32),
    hmac_tag BYTEA NOT NULL CHECK (octet_length(hmac_tag) = 32),
    signing_key_id VARCHAR(64) NOT NULL,
    state VARCHAR(32) NOT NULL CHECK (state IN (
        'ISSUED', 'SENT_TO_PROVIDER', 'AUTHORIZED_AT_PROVIDER',
        'CAPTURED', 'PROVIDER_DECLINED', 'UNKNOWN_IN_DOUBT',
        'ABORTED_ON_REVOCATION', 'EXPIRED'
    )),
    retry_prohibited BOOLEAN NOT NULL DEFAULT FALSE,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > issued_at),
    FOREIGN KEY (mission_id, mission_version) REFERENCES mission_versions(mission_id, version) ON DELETE RESTRICT
);

CREATE INDEX permits_mission_state_idx ON permits(mission_id, state);

CREATE TABLE audit_events (
    seq_no BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    event_type VARCHAR(64) NOT NULL,
    actor_type VARCHAR(32) NOT NULL,
    actor_id VARCHAR(128),
    mission_id VARCHAR(64),
    attempt_id UUID,
    server_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    canonical_event_json JSONB NOT NULL,
    reason_codes TEXT[] NOT NULL DEFAULT '{}',
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    curr_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(curr_hash) = 32)
);

CREATE INDEX audit_events_mission_idx ON audit_events(mission_id, seq_no);
CREATE INDEX audit_events_attempt_idx ON audit_events(attempt_id);

CREATE OR REPLACE FUNCTION prevent_audit_events_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is strictly append-only';
END;
$$;

CREATE TRIGGER trg_audit_events_immutable
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_events_mutation();

-- SECURITY DEFINER append helper owned by payguard_audit_writer so payguard_app can
-- record audit events atomically inside authorization transactions without holding direct
-- table write privileges on audit_events.
CREATE OR REPLACE FUNCTION payguard_append_audit_event(
    p_event_id UUID,
    p_event_type VARCHAR,
    p_actor_type VARCHAR,
    p_actor_id VARCHAR,
    p_mission_id VARCHAR,
    p_attempt_id UUID,
    p_canonical_event_json JSONB,
    p_reason_codes TEXT[],
    p_prev_hash BYTEA,
    p_curr_hash BYTEA
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_seq_no BIGINT;
BEGIN
    INSERT INTO audit_events (
        event_id,
        event_type,
        actor_type,
        actor_id,
        mission_id,
        attempt_id,
        canonical_event_json,
        reason_codes,
        prev_hash,
        curr_hash
    ) VALUES (
        p_event_id,
        p_event_type,
        p_actor_type,
        p_actor_id,
        p_mission_id,
        p_attempt_id,
        p_canonical_event_json,
        COALESCE(p_reason_codes, '{}'),
        p_prev_hash,
        p_curr_hash
    )
    RETURNING seq_no INTO v_seq_no;

    RETURN v_seq_no;
END;
$$;

ALTER FUNCTION payguard_append_audit_event(
    UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, JSONB, TEXT[], BYTEA, BYTEA
) OWNER TO payguard_audit_writer;

-- Strict least-privilege grants
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;

-- payguard_app: operational read/write; append-only on mission_versions, agent_request_nonces, consumed_ap2_mandates;
-- NO direct INSERT/UPDATE/DELETE on audit_events (must go through SECURITY DEFINER helper).
GRANT SELECT, INSERT, UPDATE ON
    cryptographic_keys,
    users,
    webauthn_credentials,
    webauthn_challenges,
    sessions,
    agents,
    agent_keys,
    capability_grants,
    missions,
    approvals,
    payment_attempts,
    permits
TO payguard_app;

GRANT SELECT, INSERT ON
    mission_versions,
    agent_request_nonces,
    consumed_ap2_mandates
TO payguard_app;

GRANT EXECUTE ON FUNCTION payguard_append_audit_event(
    UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, JSONB, TEXT[], BYTEA, BYTEA
) TO payguard_app;

-- payguard_audit_writer: append & read audit_events only; zero access to operational/secret tables.
GRANT SELECT, INSERT ON audit_events TO payguard_audit_writer;
GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_no_seq TO payguard_audit_writer;
GRANT EXECUTE ON FUNCTION payguard_append_audit_event(
    UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, JSONB, TEXT[], BYTEA, BYTEA
) TO payguard_audit_writer;

-- payguard_audit_verifier: read-only verification view; zero writes and zero access to sessions/users/webauthn secrets.
GRANT SELECT ON
    audit_events,
    missions,
    mission_versions,
    payment_attempts,
    permits,
    cryptographic_keys
TO payguard_audit_verifier;
