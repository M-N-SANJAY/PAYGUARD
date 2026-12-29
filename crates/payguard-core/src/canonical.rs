//! Deterministic, versioned canonical serialization for PAYGUARD security records.
//!
//! Format invariants (shared byte-for-byte with `gateway/internal/crypto/canonical.go`):
//! - Objects emit keys sorted lexicographically by UTF-8 byte order after Unicode NFC normalization.
//! - Duplicate keys after NFC normalization are rejected.
//! - Strings are Unicode NFC normalized, CRLF (`\r\n`) is normalized to LF (`\n`), and JSON-escaped
//!   without HTML escaping (`<`, `>`, `&` remain literal UTF-8 bytes).
//! - Numbers must be exact signed (`i64`) or unsigned (`u64`) integers; floating-point numbers fail closed.
//! - Explicit `null` values are preserved.
//! - Zero insignificant whitespace.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::domain::{AuthorizationRequest, LineItem, Mission};
use crate::money::PriceBreakdown;

pub const CANONICAL_PERMIT_V1: &str = "payguard.canonical.permit.v1";
pub const CANONICAL_PERMIT_V2: &str = "payguard.canonical.permit.v2";
pub const CANONICAL_APPROVAL_V1: &str = "payguard.canonical.approval.v1";
pub const CANONICAL_APPROVAL_V2: &str = "payguard.canonical.approval.v2";
pub const CANONICAL_MISSION_V1: &str = "payguard.canonical.mission.v1";
pub const CANONICAL_MISSION_V2: &str = "payguard.canonical.mission.v2";
pub const CANONICAL_REQUEST_V1: &str = "payguard.canonical.request.v1";
pub const CANONICAL_AGENT_HTTP_SIG_V1: &str = "payguard.agent-sig.v1";
pub const CANONICAL_SELLER_QUOTE_V1: &str = "payguard.canonical.seller-quote.v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("floating-point numbers are forbidden in canonical security payloads")]
    FloatingPointForbidden,
    #[error("duplicate object key '{0}' after Unicode NFC normalization")]
    DuplicateNormalizedKey(String),
    #[error("canonical serialization failed: {0}")]
    SerializationFailed(String),
}

fn normalize_text(input: &str) -> String {
    let normalized: String = input.nfc().collect();
    if normalized.contains("\r\n") {
        normalized.replace("\r\n", "\n")
    } else {
        normalized
    }
}

fn write_json_string(raw: &str, out: &mut Vec<u8>) {
    let normalized = normalize_text(raw);
    out.push(b'"');
    for ch in normalized.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_canonical_value(val: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => match (num.as_i64(), num.as_u64()) {
            (Some(i), _) => out.extend_from_slice(i.to_string().as_bytes()),
            (None, Some(u)) => out.extend_from_slice(u.to_string().as_bytes()),
            (None, None) => return Err(CanonicalError::FloatingPointForbidden),
        },
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, &Value> = BTreeMap::new();
            for (k, v) in map {
                let nk = normalize_text(k);
                if sorted.insert(nk.clone(), v).is_some() {
                    return Err(CanonicalError::DuplicateNormalizedKey(nk));
                }
            }
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_json_string(&k, out);
                out.push(b':');
                write_canonical_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Serialize a `serde_json::Value` using PAYGUARD's deterministic canonical JSON rules.
pub fn canonicalize_value(val: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::with_capacity(256);
    write_canonical_value(val, &mut out)?;
    Ok(out)
}

/// Serialize any `Serialize` type into deterministic canonical JSON bytes.
pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let val = serde_json::to_value(value)
        .map_err(|e| CanonicalError::SerializationFailed(e.to_string()))?;
    canonicalize_value(&val)
}

/// Compute SHA-256 digest over deterministic canonical JSON bytes.
pub fn canonical_sha256<T: Serialize>(value: &T) -> Result<[u8; 32], CanonicalError> {
    let bytes = canonical_bytes(value)?;
    let digest = Sha256::digest(&bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    Ok(arr)
}

/// Compute lowercase hex SHA-256 digest over deterministic canonical JSON bytes.
pub fn canonical_sha256_hex<T: Serialize>(value: &T) -> Result<String, CanonicalError> {
    Ok(hex::encode(canonical_sha256(value)?))
}

/// Versioned canonical payload for HMAC-authenticated authorization permits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalPermitPayloadV1<'a> {
    pub schema_version: &'static str,
    pub permit_id: &'a str,
    pub signing_key_id: &'a str,
    pub tx_id: &'a str,
    pub mission_id: &'a str,
    pub agent_id: &'a str,
    pub merchant_id: &'a str,
    pub payee_id: &'a str,
    pub authorized_amount_paise: u64,
    pub currency: &'a str,
    pub checkout_hash: &'a str,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Versioned canonical payload for HMAC-authenticated human user approvals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalApprovalPayloadV1<'a> {
    pub schema_version: &'static str,
    pub approval_token_id: &'a str,
    pub signing_key_id: &'a str,
    pub mission_id: &'a str,
    pub tx_id: &'a str,
    pub checkout_hash: &'a str,
    pub merchant_id: &'a str,
    pub payee_id: &'a str,
    pub amount_paise: u64,
    pub currency: &'a str,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Versioned canonical payload binding all security-relevant Mission fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalMissionPayloadV1<'a> {
    pub schema_version: &'static str,
    pub mission_id: &'a str,
    pub agent_id: &'a str,
    pub purpose: &'a str,
    pub currency: &'a str,
    pub max_item_price_paise: u64,
    pub max_total_expenditure_paise: u64,
    pub max_quantity_per_tx: u32,
    pub max_cumulative_quantity: u32,
    pub version: u64,
    pub verified_merchants_only: bool,
    pub first_time_merchant_requires_approval: bool,
    pub max_price_drift_bps: u32,
    pub fee_policy: &'a crate::domain::FeePolicy,
    pub velocity_window_secs: i64,
    pub velocity_ask_after_requests: usize,
    pub velocity_block_after_requests: usize,
    pub valid_from_unix_ts: i64,
    pub valid_until_unix_ts: i64,
    pub permit_ttl_secs: i64,
    pub require_ap2_evidence: bool,
}

impl<'a> CanonicalMissionPayloadV1<'a> {
    pub fn from_mission(m: &'a Mission) -> Self {
        Self {
            schema_version: CANONICAL_MISSION_V1,
            mission_id: &m.mission_id,
            agent_id: &m.agent_id,
            purpose: &m.purpose,
            currency: m.currency.as_str(),
            max_item_price_paise: m.max_item_price_paise,
            max_total_expenditure_paise: m.max_total_expenditure_paise,
            max_quantity_per_tx: m.max_quantity_per_tx,
            max_cumulative_quantity: m.max_cumulative_quantity,
            version: m.version,
            verified_merchants_only: m.verified_merchants_only,
            first_time_merchant_requires_approval: m.first_time_merchant_requires_approval,
            max_price_drift_bps: m.max_price_drift_bps,
            fee_policy: &m.fee_policy,
            velocity_window_secs: m.velocity_policy.window_secs,
            velocity_ask_after_requests: m.velocity_policy.ask_user_after_requests,
            velocity_block_after_requests: m.velocity_policy.block_after_requests,
            valid_from_unix_ts: m.valid_from_unix_ts,
            valid_until_unix_ts: m.valid_until_unix_ts,
            permit_ttl_secs: m.permit_ttl_secs,
            require_ap2_evidence: m.require_ap2_evidence,
        }
    }
}

/// Versioned canonical envelope for full-request idempotency fingerprinting.
#[derive(Debug, Serialize)]
pub struct CanonicalRequestEnvelopeV1<'a> {
    pub schema_version: &'static str,
    pub auth_agent_id: &'a str,
    pub request: &'a AuthorizationRequest,
}

/// Versioned canonical payload for Ed25519 agent HTTP request signatures.
/// Matches `gateway/internal/crypto/ed25519_sig.go` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalAgentHttpSigPayloadV1<'a> {
    pub schema_version: &'static str,
    pub agent_id: &'a str,
    pub key_id: &'a str,
    pub timestamp_unix: i64,
    pub nonce: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub content_type: &'a str,
    pub body_sha256_hex: &'a str,
}

impl<'a> CanonicalAgentHttpSigPayloadV1<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent_id: &'a str,
        key_id: &'a str,
        timestamp_unix: i64,
        nonce: &'a str,
        method: &'a str,
        path: &'a str,
        content_type: &'a str,
        body_sha256_hex: &'a str,
    ) -> Self {
        Self {
            schema_version: CANONICAL_AGENT_HTTP_SIG_V1,
            agent_id,
            key_id,
            timestamp_unix,
            nonce,
            method,
            path,
            content_type,
            body_sha256_hex,
        }
    }
}

/// Versioned canonical payload for Batch 2 seller-signed quotes (matches Go byte-for-byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalSellerQuotePayloadV1<'a> {
    pub schema_version: &'static str,
    pub signing_key_id: &'a str,
    pub quote_id: &'a str,
    pub merchant_id: &'a str,
    pub checkout_domain: &'a str,
    pub payee_id: &'a str,
    pub currency: &'a str,
    pub line_items: &'a [LineItem],
    pub price_breakdown: &'a PriceBreakdown,
    pub total_paise: u64,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Versioned canonical payload for Batch 2 Mission digesting (matches Go byte-for-byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalMissionPayloadV2<'a> {
    pub schema_version: &'static str,
    pub mission_id: &'a str,
    pub owner_user_id: &'a str,
    pub agent_id: &'a str,
    pub purpose: &'a str,
    pub currency: &'a str,
    pub max_item_price_paise: u64,
    pub max_total_expenditure_paise: u64,
    pub max_quantity_per_tx: u32,
    pub max_cumulative_quantity: u32,
    pub version: u64,
    pub verified_merchants_only: bool,
    pub first_time_merchant_requires_approval: bool,
    pub max_price_drift_bps: u32,
    pub fee_policy: &'a crate::domain::FeePolicy,
    pub velocity_window_secs: i64,
    pub velocity_ask_after_requests: usize,
    pub velocity_block_after_requests: usize,
    pub valid_from_unix_ts: i64,
    pub valid_until_unix_ts: i64,
    pub permit_ttl_secs: i64,
    pub require_ap2_evidence: bool,
    pub require_seller_quote: bool,
}

/// Versioned canonical payload for Batch 2 permits bound to Mission version/digest and seller quote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalPermitPayloadV2<'a> {
    pub schema_version: &'static str,
    pub permit_id: &'a str,
    pub signing_key_id: &'a str,
    pub tx_id: &'a str,
    pub mission_id: &'a str,
    pub mission_version: u64,
    pub mission_digest_hex: &'a str,
    pub agent_id: &'a str,
    pub merchant_id: &'a str,
    pub payee_id: &'a str,
    pub authorized_amount_paise: u64,
    pub currency: &'a str,
    pub checkout_hash: &'a str,
    pub seller_quote_digest_hex: Option<&'a str>,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Versioned canonical payload for Batch 2 user approvals bound to Mission version & digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanonicalApprovalPayloadV2<'a> {
    pub schema_version: &'static str,
    pub approval_token_id: &'a str,
    pub signing_key_id: &'a str,
    pub mission_id: &'a str,
    pub mission_version: u64,
    pub mission_digest_hex: &'a str,
    pub tx_id: &'a str,
    pub checkout_hash: &'a str,
    pub merchant_id: &'a str,
    pub payee_id: &'a str,
    pub amount_paise: u64,
    pub currency: &'a str,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}
