//! Versioned Rust mirror of the Python AP2 adapter JSON contract (`payguard.ap2.v1`).
//!
//! All types deny unknown fields so malformed or injected properties fail closed.

use serde::{Deserialize, Serialize};

/// Contract version string required on every request and response.
pub const AP2_CONTRACT_VERSION: &str = "payguard.ap2.v1";

/// Official AP2 authorization modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Ap2FlowMode {
    Direct,
    Autonomous,
}

/// Public JWKs supplied from Rust's trusted registries (never private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeysPayload {
    pub user_issuer_public_jwk: serde_json::Value,
    pub expected_agent_public_jwk: Option<serde_json::Value>,
    pub merchant_public_jwk: Option<serde_json::Value>,
    pub receipt_issuer_public_jwk: Option<serde_json::Value>,
}

/// Raw signed AP2 artifacts presented for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2ArtifactsPayload {
    pub checkout_mandate_token: String,
    pub payment_mandate_token: String,
    pub checkout_jwt: String,
    pub receipt_jwt: Option<String>,
    pub is_payment_receipt: bool,
}

/// Request sent from Rust authorization core to Python AP2 adapter over stdin JSON.
///
/// `evaluation_unix_ts` is always populated by Rust from the trusted clock before
/// invoking Python; any timestamp provided in untrusted agent JSON is ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2VerificationRequest {
    pub contract_version: String,
    pub request_id: String,
    pub tx_id: String,
    pub evaluation_unix_ts: i64,
    pub flow_mode: Ap2FlowMode,
    pub expected_audience_checkout: Option<String>,
    pub expected_nonce_checkout: Option<String>,
    pub expected_audience_payment: Option<String>,
    pub expected_nonce_payment: Option<String>,
    pub trusted_keys: TrustedKeysPayload,
    pub artifacts: Ap2ArtifactsPayload,
}

/// Verified line item extracted from the merchant-signed Checkout JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedLineItem {
    pub id: String,
    pub sku: String,
    pub title: String,
    pub quantity: u32,
    pub unit_price_minor: u64,
}

/// Verified total entry extracted from the merchant-signed Checkout JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedTotalEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    pub amount_minor: i64,
    pub display_text: Option<String>,
}

/// Cryptographically verified claims returned by Python for independent Rust validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAp2Evidence {
    pub flow_mode: Ap2FlowMode,
    pub checkout_mandate_vct: String,
    pub open_checkout_mandate_vct: Option<String>,
    pub payment_mandate_vct: String,
    pub open_payment_mandate_vct: Option<String>,
    pub checkout_id: String,
    pub computed_checkout_hash: String,
    pub closed_checkout_hash: String,
    pub payment_transaction_id: String,
    pub open_checkout_sd_hash: Option<String>,
    pub open_payment_conditional_tx_id: Option<String>,
    pub bound_agent_jwk_thumbprint: Option<String>,
    pub checkout_merchant_id: String,
    pub checkout_merchant_name: String,
    pub checkout_merchant_website: Option<String>,
    pub payment_payee_id: String,
    pub payment_payee_name: String,
    pub payment_payee_website: Option<String>,
    pub checkout_currency: String,
    pub payment_currency: String,
    pub checkout_subtotal_minor: u64,
    pub checkout_total_minor: u64,
    pub checkout_totals: Vec<VerifiedTotalEntry>,
    pub checkout_line_items: Vec<VerifiedLineItem>,
    pub payment_amount_minor: u64,
    pub open_payment_max_amount_minor: Option<u64>,
    pub open_payment_currency: Option<String>,
    pub min_exp_unix_ts: Option<i64>,
    pub max_iat_unix_ts: Option<i64>,
    pub closed_payment_leaf_hash: String,
    pub receipt_verified: Option<bool>,
    pub receipt_reference: Option<String>,
}

/// Response returned from Python AP2 adapter over stdout JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2VerificationResponse {
    pub contract_version: String,
    pub request_id: String,
    pub tx_id: String,
    pub verified: bool,
    pub error_codes: Vec<String>,
    pub error_detail: Option<String>,
    pub extracted_evidence: Option<VerifiedAp2Evidence>,
}
