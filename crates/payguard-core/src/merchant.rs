//! Merchant identity registry, strict domain canonicalization, and decoupled history store.
//!
//! Merchant verification status is strictly separated from historical transaction records.
//! Domain string similarity is never treated as proof of identity.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Verification status of a registered merchant identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MerchantVerificationStatus {
    Verified,
    Unverified,
    FlaggedLookalike,
}

/// Authoritative merchant record stored inside PAYGUARD's registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerchantRecord {
    pub merchant_id: String,
    pub display_name: String,
    pub canonical_domain: String,
    pub allowed_subdomains: Vec<String>,
    pub registered_payee_id: String,
    pub verification_status: MerchantVerificationStatus,
    pub public_jwk: Option<serde_json::Value>,
}

/// Errors encountered while canonicalizing a merchant checkout domain.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("domain input is empty")]
    Empty,
    #[error("domain contains forbidden whitespace or control characters")]
    ControlOrWhitespace,
    #[error("domain contains forbidden URL userinfo '@'")]
    ContainsUserInfo,
    #[error("unsupported insecure or unknown URL scheme '{0}'")]
    UnsupportedScheme(String),
    #[error("IP literal hosts are not accepted as canonical merchant domains")]
    IpLiteralNotAllowed,
    #[error("domain contains malformed empty label or repeated dots")]
    MalformedLabels,
    #[error("IDNA strict validation failed: {0}")]
    IdnaError(String),
}

/// Canonicalize a bare domain or `https://` URL host strictly to lowercase ASCII punycode.
///
/// Handles:
/// - Single trailing root dot (`amazon.in.` -> `amazon.in`).
/// - Double trailing dots (`amazon.in..` -> rejected).
/// - IDN / punycode conversion via `idna::domain_to_ascii_strict`.
/// - Rejection of `http://`, userinfo `@`, whitespace, control chars, IP literals.
pub fn canonicalize_domain(input: &str) -> Result<String, DomainError> {
    if input.is_empty() {
        return Err(DomainError::Empty);
    }
    if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DomainError::ControlOrWhitespace);
    }

    let without_scheme = if let Some((scheme, rest)) = input.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(DomainError::UnsupportedScheme(scheme.to_string()));
        }
        rest
    } else {
        input
    };

    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();

    if authority.is_empty() {
        return Err(DomainError::Empty);
    }
    if authority.contains('@') {
        return Err(DomainError::ContainsUserInfo);
    }
    if authority.starts_with('[') && authority.contains(']') {
        return Err(DomainError::IpLiteralNotAllowed);
    }

    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some((_, _)) => return Err(DomainError::MalformedLabels),
        None => authority,
    };

    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return Err(DomainError::MalformedLabels);
    }

    let stripped = host.strip_suffix('.').unwrap_or(host);
    if stripped.is_empty() {
        return Err(DomainError::Empty);
    }

    if stripped.parse::<std::net::IpAddr>().is_ok() {
        return Err(DomainError::IpLiteralNotAllowed);
    }

    let ascii = idna::domain_to_ascii_strict(stripped)
        .map_err(|e| DomainError::IdnaError(e.to_string()))?;

    if !ascii.contains('.') || ascii.split('.').any(str::is_empty) {
        return Err(DomainError::MalformedLabels);
    }

    Ok(ascii.to_ascii_lowercase())
}

/// Authoritative registry of merchant identities (independent of transaction history).
#[derive(Debug, Clone, Default)]
pub struct MerchantRegistry {
    merchants: BTreeMap<String, MerchantRecord>,
}

impl MerchantRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, record: MerchantRecord) {
        self.merchants.insert(record.merchant_id.clone(), record);
    }

    pub fn get(&self, merchant_id: &str) -> Option<&MerchantRecord> {
        self.merchants.get(merchant_id)
    }

    pub fn list(&self) -> Vec<&MerchantRecord> {
        self.merchants.values().collect()
    }
}

/// Decoupled registry tracking whether a merchant has been previously paid by this user.
///
/// Being present here NEVER proves current checkout authenticity or overrides verification checks.
#[derive(Debug, Clone, Default)]
pub struct MerchantHistoryRegistry {
    previously_paid_merchants: HashSet<String>,
}

impl MerchantHistoryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_previously_paid(&mut self, merchant_id: impl Into<String>) {
        self.previously_paid_merchants.insert(merchant_id.into());
    }

    pub fn has_previously_paid(&self, merchant_id: &str) -> bool {
        self.previously_paid_merchants.contains(merchant_id)
    }
}
