-- 0004_batch2_enforcement_integrity.down.sql

REVOKE UPDATE (approval_hmac, approval_key_id, approved_by_user_id, approved_by_session_id, approved_at)
    ON mission_versions FROM payguard_app;

REVOKE ALL ON FUNCTION payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
) FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;
REVOKE ALL ON FUNCTION payguard_lock_audit_head() FROM PUBLIC, payguard_app, payguard_audit_writer, payguard_audit_verifier;

DROP FUNCTION IF EXISTS payguard_append_audit_event_v2(
    BIGINT, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID, TIMESTAMPTZ, BYTEA, JSONB, TEXT[], BYTEA, BYTEA
);
DROP FUNCTION IF EXISTS payguard_lock_audit_head();

DROP TRIGGER IF EXISTS trg_audit_chain_state_no_delete ON audit_chain_state;
DROP FUNCTION IF EXISTS prevent_audit_chain_state_delete();
DROP TABLE IF EXISTS audit_chain_state;

ALTER TABLE audit_events
    DROP COLUMN IF EXISTS canonical_event_bytes;

ALTER TABLE permits
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS capture_ref,
    DROP COLUMN IF EXISTS provider_ref,
    DROP COLUMN IF EXISTS seller_quote_digest_sha256,
    DROP COLUMN IF EXISTS mission_digest_sha256;

ALTER TABLE permits
    DROP CONSTRAINT IF EXISTS permits_state_check;
ALTER TABLE permits
    ADD CONSTRAINT permits_state_check CHECK (state IN (
        'ISSUED', 'SENT_TO_PROVIDER', 'AUTHORIZED_AT_PROVIDER',
        'CAPTURED', 'PROVIDER_DECLINED', 'UNKNOWN_IN_DOUBT',
        'ABORTED_ON_REVOCATION', 'EXPIRED'
    ));

DROP INDEX IF EXISTS payment_attempts_velocity_idx;
DROP INDEX IF EXISTS payment_attempts_reconcile_idx;

ALTER TABLE payment_attempts
    DROP COLUMN IF EXISTS last_reconciled_at,
    DROP COLUMN IF EXISTS reconcile_attempts,
    DROP COLUMN IF EXISTS reconcile_lease_until,
    DROP COLUMN IF EXISTS reconcile_lease_owner,
    DROP COLUMN IF EXISTS response_json,
    DROP COLUMN IF EXISTS provider_code,
    DROP COLUMN IF EXISTS capture_ref,
    DROP COLUMN IF EXISTS capture_idempotency_key,
    DROP COLUMN IF EXISTS provider_idempotency_key,
    DROP COLUMN IF EXISTS seller_quote_digest_sha256,
    DROP COLUMN IF EXISTS seller_quote_id;

ALTER TABLE payment_attempts
    DROP CONSTRAINT IF EXISTS payment_attempts_state_check;
ALTER TABLE payment_attempts
    ADD CONSTRAINT payment_attempts_state_check CHECK (state IN (
        'RECEIVED', 'BLOCKED', 'ASK_USER', 'HELD', 'SENT',
        'SUCCEEDED', 'FAILED', 'UNKNOWN'
    ));

ALTER TABLE approvals
    DROP COLUMN IF EXISTS mission_digest_sha256;

ALTER TABLE missions
    DROP COLUMN IF EXISTS require_seller_quote;

DROP TABLE IF EXISTS merchant_keys;
DROP TABLE IF EXISTS merchants;
