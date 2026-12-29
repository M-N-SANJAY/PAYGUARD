//! Trusted seller-signed quote verification for non-AP2 payment paths.
//!
//! Agent-supplied `checkout_hash`, `line_items`, and `price_breakdown` are never
//! trustworthy evidence on their own. When enforcing seller quotes, PAYGUARD requires
//! an Ed25519 signature from an active, non-revoked merchant key registered in the
//! trusted merchant registry, bound to the exact merchant, domain, payee, items,
//! quantities, currency, total amount, quote identity, and expiry window.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_bytes, canonical_sha256_hex, CanonicalError, CanonicalSellerQuotePayloadV1,
    CANONICAL_SELLER_QUOTE_V1,
};
use crate::domain::{AuthorizationRequest, LineItem, ReasonCode};
use crate::merchant::{canonicalize_domain, MerchantRecord, MerchantVerificationStatus};
use crate::money::{Currency, PriceBreakdown};

/// Lifecycle status of a registered merchant Ed25519 signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MerchantKeyStatus {
    Active,
    Retired,
    Revoked,
}

/// Authoritative merchant Ed25519 public key record from the trusted registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantKeyRecord {
    pub key_id: String,
    pub key_version: u32,
    pub public_key_bytes: [u8; 32],
    pub status: MerchantKeyStatus,
    #[serde(default)]
    pub expires_at_unix_ts: Option<i64>,
}

/// Canonical seller quote payload signed by the merchant's Ed25519 private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SellerQuotePayload {
    pub quote_id: String,
    pub merchant_id: String,
    pub checkout_domain: String,
    pub payee_id: String,
    pub currency: Currency,
    pub line_items: Vec<LineItem>,
    pub price_breakdown: PriceBreakdown,
    pub total_paise: u64,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Merchant-signed checkout quote presented alongside a non-AP2 authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSellerQuote {
    pub payload: SellerQuotePayload,
    pub signing_key_id: String,
    pub signature_hex: String,
}

/// Result of successfully verifying a trusted seller-signed quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSellerQuote {
    pub quote_id: String,
    pub digest_hex: String,
    pub expires_at_unix_ts: i64,
}

/// Deterministic canonical JSON bytes signed by the merchant Ed25519 key.
pub fn canonical_seller_quote_bytes(
    signing_key_id: &str,
    payload: &SellerQuotePayload,
) -> Result<Vec<u8>, CanonicalError> {
    let canonical = CanonicalSellerQuotePayloadV1 {
        schema_version: CANONICAL_SELLER_QUOTE_V1,
        signing_key_id,
        quote_id: &payload.quote_id,
        merchant_id: &payload.merchant_id,
        checkout_domain: &payload.checkout_domain,
        payee_id: &payload.payee_id,
        currency: payload.currency.as_str(),
        line_items: &payload.line_items,
        price_breakdown: &payload.price_breakdown,
        total_paise: payload.total_paise,
        issued_at_unix_ts: payload.issued_at_unix_ts,
        expires_at_unix_ts: payload.expires_at_unix_ts,
    };
    canonical_bytes(&canonical)
}

/// Lowercase hex SHA-256 digest of the canonical seller quote payload.
pub fn canonical_seller_quote_digest_hex(
    signing_key_id: &str,
    payload: &SellerQuotePayload,
) -> Result<String, CanonicalError> {
    let canonical = CanonicalSellerQuotePayloadV1 {
        schema_version: CANONICAL_SELLER_QUOTE_V1,
        signing_key_id,
        quote_id: &payload.quote_id,
        merchant_id: &payload.merchant_id,
        checkout_domain: &payload.checkout_domain,
        payee_id: &payload.payee_id,
        currency: payload.currency.as_str(),
        line_items: &payload.line_items,
        price_breakdown: &payload.price_breakdown,
        total_paise: payload.total_paise,
        issued_at_unix_ts: payload.issued_at_unix_ts,
        expires_at_unix_ts: payload.expires_at_unix_ts,
    };
    canonical_sha256_hex(&canonical)
}

/// Helper for merchants/tests to sign a canonical seller quote with Ed25519.
pub fn sign_seller_quote(
    signing_key: &SigningKey,
    signing_key_id: impl Into<String>,
    payload: SellerQuotePayload,
) -> Result<SignedSellerQuote, CanonicalError> {
    let key_id = signing_key_id.into();
    let msg = canonical_seller_quote_bytes(&key_id, &payload)?;
    let sig = signing_key.sign(&msg);
    Ok(SignedSellerQuote {
        payload,
        signing_key_id: key_id,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Maximum allowed clock skew in the future for `issued_at_unix_ts` (seconds).
const MAX_QUOTE_FUTURE_SKEW_SECS: i64 = 60;

/// Fail-closed verification of a seller-signed quote against the trusted merchant registry
/// and the agent's submitted payment authorization request.
pub fn verify_seller_quote(
    quote: &SignedSellerQuote,
    merchant: &MerchantRecord,
    merchant_keys: &[MerchantKeyRecord],
    req: &AuthorizationRequest,
    trusted_now: i64,
) -> Result<VerifiedSellerQuote, Vec<ReasonCode>> {
    let mut errors = Vec::new();

    if quote.payload.quote_id.trim().is_empty() {
        errors.push(ReasonCode::SellerQuoteMismatch);
    }

    if merchant.verification_status == MerchantVerificationStatus::FlaggedLookalike {
        errors.push(ReasonCode::LookalikeDomainBlocked);
    } else if merchant.verification_status != MerchantVerificationStatus::Verified {
        errors.push(ReasonCode::MerchantUnverified);
    }

    // Look up the signing key in the trusted merchant key registry.
    let key_opt = merchant_keys
        .iter()
        .find(|k| k.key_id == quote.signing_key_id);
    match key_opt {
        None => {
            errors.push(ReasonCode::MerchantKeyNotFound);
        }
        Some(key_rec) => {
            match key_rec.status {
                MerchantKeyStatus::Active => {}
                MerchantKeyStatus::Retired | MerchantKeyStatus::Revoked => {
                    errors.push(ReasonCode::MerchantKeyRevoked);
                }
            }
            if let Some(exp) = key_rec.expires_at_unix_ts {
                if trusted_now >= exp {
                    errors.push(ReasonCode::MerchantKeyExpired);
                }
            }
            // Verify Ed25519 signature over canonical quote bytes even when checking other errors.
            match (
                canonical_seller_quote_bytes(&quote.signing_key_id, &quote.payload),
                hex::decode(&quote.signature_hex),
                VerifyingKey::from_bytes(&key_rec.public_key_bytes),
            ) {
                (Ok(msg), Ok(sig_bytes), Ok(verifying_key)) if sig_bytes.len() == 64 => {
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(&sig_bytes);
                    let sig = Signature::from_bytes(&arr);
                    if verifying_key.verify(&msg, &sig).is_err() {
                        errors.push(ReasonCode::SellerQuoteInvalidSignature);
                    }
                }
                _ => {
                    errors.push(ReasonCode::SellerQuoteInvalidSignature);
                }
            }
        }
    }

    // Expiry & issuance window checks (exclusive upper bound matching JWT/permit semantics).
    if quote.payload.expires_at_unix_ts <= quote.payload.issued_at_unix_ts
        || trusted_now >= quote.payload.expires_at_unix_ts
        || quote.payload.issued_at_unix_ts > trusted_now.saturating_add(MAX_QUOTE_FUTURE_SKEW_SECS)
    {
        errors.push(ReasonCode::SellerQuoteExpired);
    }

    // Merchant binding.
    if quote.payload.merchant_id != merchant.merchant_id
        || quote.payload.merchant_id != req.merchant_id
    {
        errors.push(ReasonCode::SellerQuoteMismatch);
    }

    // Canonical domain binding.
    match (
        canonicalize_domain(&quote.payload.checkout_domain),
        canonicalize_domain(&req.checkout_domain),
    ) {
        (Ok(q_host), Ok(r_host)) => {
            let domain_allowed = |host: &str| {
                host == merchant.canonical_domain
                    || merchant
                        .allowed_subdomains
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(host))
            };
            if q_host != r_host || !domain_allowed(&q_host) {
                errors.push(ReasonCode::MerchantDomainMismatch);
            }
        }
        _ => errors.push(ReasonCode::InvalidMerchantDomain),
    }

    // Payee binding (reject substitution by agent or quote).
    if quote.payload.payee_id != merchant.registered_payee_id
        || quote.payload.payee_id != req.payee_id
    {
        errors.push(ReasonCode::PayeeMismatch);
    }

    // Currency, line items, quantities, price breakdown, and total binding.
    if quote.payload.currency != req.currency {
        errors.push(ReasonCode::CurrencyMismatch);
    }
    if quote.payload.line_items != req.line_items
        || quote.payload.price_breakdown != req.price_breakdown
        || quote.payload.total_paise != quote.payload.price_breakdown.final_payable_paise
    {
        errors.push(ReasonCode::SellerQuoteMismatch);
    }
    if quote
        .payload
        .price_breakdown
        .validate(&quote.payload.line_items)
        .is_err()
    {
        errors.push(ReasonCode::TotalBreakdownMismatch);
    }

    let digest_hex = match canonical_seller_quote_digest_hex(&quote.signing_key_id, &quote.payload)
    {
        Ok(d) => d,
        Err(_) => {
            errors.push(ReasonCode::SellerQuoteInvalidSignature);
            return Err(errors);
        }
    };

    if !req.checkout_hash.is_empty() && req.checkout_hash != digest_hex {
        errors.push(ReasonCode::SellerQuoteMismatch);
    }

    if errors.is_empty() {
        Ok(VerifiedSellerQuote {
            quote_id: quote.payload.quote_id.clone(),
            digest_hex,
            expires_at_unix_ts: quote.payload.expires_at_unix_ts,
        })
    } else {
        Err(errors)
    }
}
