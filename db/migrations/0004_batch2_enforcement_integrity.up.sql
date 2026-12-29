-- 0004_batch2_enforcement_integrity.up.sql
-- Batch 2: Trusted merchant/key registry, seller-signed quote bindings, full payment
-- execution lifecycle (including capture & reconciliation leases), mission seller-quote
-- enforcement, approval mission-digest binding, and serialized tamper-evident audit chain state.

-- 1. Trusted merchant registry
CREATE TABLE merchants (
    merchant_id VARCHAR(64) PRIMARY KEY,
    display_name VARCHAR(128) NOT NULL,
    canonical_domain VARCHAR(255) NOT NULL,
    allowed_subdomains TEXT[] NOT NULL DEFAULT '{}',
    registered_payee_id VARCHAR(64) NOT NULL,
    verification_status VARCHAR(24) NOT NULL CHECK (verification_status IN ('VERIFIED', 'UNVERIFIED', 'FLAGGED_LOOKALIKE')),
    onboarding_policy VARCHAR(32) NOT NULL DEFAULT 'EXPLICIT_ADMIN_VERIFIED',
    ap2_public_jwk JSONB,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Merchant Ed25519 signing keys (supports rotation & revocation)
CREATE TABLE merchant_keys (
    key_id VARCHAR(64) PRIMARY KEY,
    merchant_id VARCHAR(64) NOT NULL REFERENCES merchants(merchant_id) ON DELETE RESTRICT,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    algorithm VARCHAR(24) NOT NULL DEFAULT 'ED25519' CHECK (algorithm = 'ED25519'),
    public_key_bytes BYTEA NOT NULL CHECK (octet_length(public_key_bytes) = 32),
    public_key_fingerprint BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key_fingerprint) = 32),
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    rotated_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    UNIQUE (merchant_id, key_version)
);

CREATE INDEX merchant_keys_merchant_status_idx ON merchant_keys(merchant_id, status);

-- 3. Mission seller-quote enforcement flag (defaults TRUE for durable PG missions)
ALTER TABLE missions
    ADD COLUMN require_seller_quote BOOLEAN NOT NULL DEFAULT TRUE;

-- 4. Approval binding to exact canonical Mission digest
ALTER TABLE approvals
    ADD COLUMN mission_digest_sha256 BYTEA CHECK (mission_digest_sha256 IS NULL OR octet_length(mission_digest_sha256) = 32);

-- 5. Full payment attempt lifecycle, seller-quote binding, provider idempotency, capture & reconciliation leases
ALTER TABLE payment_attempts
    DROP CONSTRAINT payment_attempts_state_check;

ALTER TABLE payment_attempts
    ADD CONSTRAINT payment_attempts_state_check CHECK (state IN (
        'RECEIVED', 'BLOCKED', 'ASK_USER', 'HELD', 'SENT',
        'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'SUCCEEDED',
        'FAILED', 'UNKNOWN', 'ABORTED', 'EXPIRED'
    ));

ALTER TABLE payment_attempts
    ADD COLUMN seller_quote_id VARCHAR(128),
    ADD COLUMN seller_quote_digest_sha256 BYTEA CHECK (seller_quote_digest_sha256 IS NULL OR octet_length(seller_quote_digest_sha256) = 32),
    ADD COLUMN provider_idempotency_key VARCHAR(128) UNIQUE,
    ADD COLUMN capture_idempotency_key VARCHAR(128) UNIQUE,
    ADD COLUMN capture_ref TEXT,
    ADD COLUMN provider_code VARCHAR(64),
    ADD COLUMN response_json JSONB,
    ADD COLUMN reconcile_lease_owner VARCHAR(128),
    ADD COLUMN reconcile_lease_until TIMESTAMPTZ,
    ADD COLUMN reconcile_attempts INTEGER NOT NULL DEFAULT 0 CHECK (reconcile_attempts >= 0),
    ADD COLUMN last_reconciled_at TIMESTAMPTZ;

CREATE INDEX payment_attempts_reconcile_idx ON payment_attempts(state, updated_at);
CREATE INDEX payment_attempts_velocity_idx ON payment_attempts(agent_id, mission_id, created_at);

-- 6. Permit capture-pending state and exact bindings
ALTER TABLE permits
    DROP CONSTRAINT permits_state_check;

ALTER TABLE permits
    ADD CONSTRAINT permits_state_check CHECK (state IN (
        'ISSUED', 'SENT_TO_PROVIDER', 'AUTHORIZED_AT_PROVIDER',
        'CAPTURE_PENDING', 'CAPTURED', 'PROVIDER_DECLINED',
        'UNKNOWN_IN_DOUBT', 'ABORTED_ON_REVOCATION', 'EXPIRED'
    ));

ALTER TABLE permits
    ADD COLUMN mission_digest_sha256 BYTEA CHECK (mission_digest_sha256 IS NULL OR octet_length(mission_digest_sha256) = 32),
    ADD COLUMN seller_quote_digest_sha256 BYTEA CHECK (seller_quote_digest_sha256 IS NULL OR octet_length(seller_quote_digest_sha256) = 32),
    ADD COLUMN provider_ref TEXT,
    ADD COLUMN capture_ref TEXT,
    ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- 7. Append-only audit chain canonical bytes & serialized head state
ALTER TABLE audit_events
    ADD COLUMN canonical_event_bytes BYTEA;

CREATE TABLE audit_chain_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    last_seq_no BIGINT NOT NULL DEFAULT 0 CHECK (last_seq_no >= 0),
    last_hash BYTEA NOT NULL CHECK (octet_length(last_hash) = 32),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO audit_chain_state (id, last_seq_no, last_hash)
VALUES (1, 0, E'\\x0000000000000000000000000000000000000000000000000000000000000000');

CREATE OR REPLACE FUNCTION prevent_audit_chain_state_delete()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_chain_state singleton row cannot be deleted';
END;
$$;

CREATE TRIGGER trg_audit_chain_state_no_delete
    BEFORE DELETE ON audit_chain_state
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_chain_state_delete();

-- SECURITY DEFINER helpers owned by payguard_audit_writer.
-- payguard_app locks the audit head LAST in each state-transition transaction, computes
-- canonical bytes and SHA-256(prev_hash || canonical_bytes), and appends atomically.
CREATE OR REPLACE FUNCTION payguard_lock_audit_head()
RETURNS TABLE(last_seq_no BIGINT, last_hash BYTEA)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    RETURN QUERY
    SELECT s.last_seq_no, s.last_hash
    FROM audit_chain_state s
    WHERE s.id = 1
    FOR UPDATE;
END;
$$;

ALTER FUNCTION payguard_lock_audit_head() OWNER TO payguard_audit_writer;

CREATE OR REPLACE FUNCTION payguard_append_audit_event_v2(
    p_seq_no BIGINT,
    p_event_id UUID,
    p_event_type VARCHAR,
    p_actor_type VARCHAR,
    p_actor_id VARCHAR,
    p_mission_id VARCHAR,
    p_attempt_id UUID,
    p_server_timestamp TIMESTAMPTZ,
    p_canonical_event_bytes BYTEA,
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
    v_last_seq BIGINT;
    v_last_hash BYTEA;
    v_computed_hash BYTEA;
BEGIN
    IF p_canonical_event_bytes IS NULL OR octet_length(p_canonical_event_bytes) = 0 THEN
        RAISE EXCEPTION 'canonical_event_bytes must be non-empty';
    END IF;
    IF p_prev_hash IS NULL OR octet_length(p_prev_hash) <> 32 THEN
        RAISE EXCEPTION 'prev_hash must be 32 bytes';
    END IF;
    IF p_curr_hash IS NULL OR octet_length(p_curr_hash) <> 32 THEN
        RAISE EXCEPTION 'curr_hash must be 32 bytes';
    END IF;

    SELECT last_seq_no, last_hash
      INTO v_last_seq, v_last_hash
    FROM audit_chain_state
    WHERE id = 1
    FOR UPDATE;

    IF p_seq_no <> v_last_seq + 1 THEN
        RAISE EXCEPTION 'audit sequence mismatch: expected %, got %', v_last_seq + 1, p_seq_no;
    END IF;
    IF p_prev_hash <> v_last_hash THEN
        RAISE EXCEPTION 'audit prev_hash mismatch at seq_no %', p_seq_no;
    END IF;

    v_computed_hash := sha256(p_prev_hash || p_canonical_event_bytes);
    IF p_curr_hash <> v_computed_hash THEN
        RAISE EXCEPTION 'audit curr_hash mismatch at seq_no %', p_seq_no;
    END IF;

    INSERT INTO audit_events (
        seq_no,
        event_id,
        event_type,
        actor_type,
        actor_id,
        mission_id,
        attempt_id,
        server_timestamp,
        canonical_event_bytes,
        canonical_event_json,
        reason_codes,
        prev_hash,
        curr_hash
    ) VALUES (
        p_seq_no,
        p_event_id,
        p_event_type,
        p_actor_type,
        p_actor_id,
        p_mission_id,
        p_attempt_id,
        p_server_timestamp,
        p_canonical_event_bytes,
        p_canonical_event_json,
        COALESCE(p_reason_codes, '{}'),
        p_prev_hash,
        p_curr_hash
    );

    PERFORM setval('audit_events_seq_no_seq', GREATEST(p_seq_no, 1), true);

    UPDATE audit_chain_state
    SET last_seq_no = p_seq_no,
        last_hash = p_curr_hash,
        updated_at = now()
    WHERE id = 1;

    RETURN p_seq_no;
END;
$$;

ALTER FUNCTION payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
) OWNER TO payguard_audit_writer;

-- Strict least-privilege grants
REVOKE ALL ON TABLE merchants, merchant_keys, audit_chain_state FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;
REVOKE ALL ON FUNCTION payguard_lock_audit_head() FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;
REVOKE ALL ON FUNCTION payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
) FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;

-- payguard_app: merchant registry R/W + audit SECURITY DEFINER RPCs ONLY (no direct audit_events or audit_chain_state access)
GRANT SELECT, INSERT, UPDATE ON merchants, merchant_keys TO payguard_app;
-- Column-level grant on mission_versions allows stamping a one-time approval while keeping
-- canonical_mission_json and canonical_digest_sha256 strictly immutable.
GRANT UPDATE (approval_hmac, approval_key_id, approved_by_user_id, approved_by_session_id, approved_at)
    ON mission_versions TO payguard_app;
GRANT EXECUTE ON FUNCTION payguard_lock_audit_head() TO payguard_app;
GRANT EXECUTE ON FUNCTION payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
) TO payguard_app;

-- payguard_audit_writer: owns SECURITY DEFINER audit functions & updates audit_chain_state
GRANT SELECT, INSERT ON audit_events TO payguard_audit_writer;
GRANT SELECT, UPDATE ON audit_chain_state TO payguard_audit_writer;
GRANT USAGE, SELECT, UPDATE ON SEQUENCE audit_events_seq_no_seq TO payguard_audit_writer;
GRANT EXECUTE ON FUNCTION payguard_lock_audit_head() TO payguard_audit_writer;
GRANT EXECUTE ON FUNCTION payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
) TO payguard_audit_writer;

-- payguard_audit_verifier: read-only verification privileges
GRANT SELECT ON audit_events, audit_chain_state, merchants, merchant_keys TO payguard_audit_verifier;
