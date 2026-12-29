//! Core domain types, decisions, and typed reason codes for PAYGUARD.

use serde::{Deserialize, Serialize};

use crate::ap2_contract::Ap2VerificationRequest;
use crate::money::{Currency, PriceBreakdown};
use crate::quote::SignedSellerQuote;

/// The three deterministic authorization decisions produced by PAYGUARD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    AskUser,
    Block,
}

impl std::fmt::Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Decision::Allow => f.write_str("ALLOW"),
            Decision::AskUser => f.write_str("ASK_USER"),
            Decision::Block => f.write_str("BLOCK"),
        }
    }
}

/// Strongly typed machine-readable reason codes emitted on every evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    // Positive / replay outcomes
    AuthorizedWithinPolicy,
    ApprovedByBoundUserConsent,
    DuplicateTransactionIdempotent,

    // Rule 1: Agent authentication
    AgentAuthenticationFailed,
    AgentIdentitySpoofing,

    // Rule 2: Mission validity
    MissionNotFound,
    MissionAgentMismatch,
    MissionInactive,
    MissionRevoked,
    MissionNotYetValid,
    MissionExpired,
    MissionVersionMismatch,
    CurrencyMismatch,
    UnauthorizedMissionModification,

    // Rule 3: Price drift, breakdown, and hidden fees
    InvalidAmount,
    ArithmeticOverflow,
    TotalBreakdownMismatch,
    PriceDriftExceeded,
    UndisclosedFeeRequiresApproval,
    UndisclosedFeeBlocked,

    // Rule 4: Merchant and payee verification
    MerchantNotFound,
    MerchantUnverified,
    InvalidMerchantDomain,
    MerchantDomainMismatch,
    UnexpectedSubdomain,
    LookalikeDomainBlocked,
    PayeeMismatch,
    FirstTimeMerchantApprovalRequired,

    // Rule 5: Quantity and budget constraints
    InvalidQuantity,
    QuantityExceeded,
    UnitPriceExceeded,
    TotalBudgetExceeded,
    CumulativeQuantityExceeded,
    CumulativeBudgetExceeded,

    // Rule 6: Duplicate protection
    DuplicateKeyParameterMismatch,

    // Rule 7: User approval binding and replay protection
    UnauthorizedApprover,
    ApprovalNotFound,
    ApprovalExpired,
    ApprovalReplayDetected,
    ApprovalBindingMismatch,

    // Rule 8 & 9: Fail-closed verification & AP2
    Ap2VerificationRequired,
    Ap2VerificationFailed,
    Ap2MandateAlreadyConsumed,
    AgentClaimMismatchWithVerifiedEvidence,
    UntrustedOverrideIgnored,
    InvalidTrustedClock,

    // Rule 10: Velocity and risk extension
    VelocityLimitRequiresApproval,
    VelocityLimitBlocked,
    RiskCheckAskUser,
    RiskCheckBlocked,
    RiskEvaluationFailed,

    // Group C: Permit and simulated payment lifecycle
    PermitNotFound,
    PermitInvalidSignature,
    PermitExpired,
    PermitAlreadyCaptured,
    CaptureWithoutAuthorization,
    MissionRevokedBeforeDispatch,
    ProviderDeclinedInsufficientFunds,
    ProviderTimeoutUnknownState,
    BlindRetryProhibitedOnUnknownState,

    // Batch 2: Durable lifecycle, seller-signed quotes, version/digest bindings
    MissionDraft,
    MissionUsedUp,
    MissionNotApproved,
    DuplicateTxId,
    SellerQuoteRequired,
    SellerQuoteInvalidSignature,
    SellerQuoteExpired,
    SellerQuoteMismatch,
    MerchantKeyNotFound,
    MerchantKeyRevoked,
    MerchantKeyExpired,
    ApprovalMissionVersionMismatch,
    ApprovalMissionDigestMismatch,
    PaymentAlreadyDispatched,
    InvalidStateTransition,

    // Batch 3: External Tazama v4.0.0 risk evaluation boundary
    TazamaUnavailable,
    TazamaTimeout,
    TazamaMalformedResult,
    TazamaCorrelationMismatch,
    TazamaReplayedResult,
    TazamaStaleResult,
    TazamaCircuitOpen,
}

impl std::fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = serde_json::to_string(self).unwrap_or_else(|_| format!("{self:?}"));
        f.write_str(s.trim_matches('"'))
    }
}

/// Lifecycle state of a user-authorized Mission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MissionStatus {
    Draft,
    Active,
    Paused,
    UsedUp,
    Revoked,
    Expired,
}

/// Policy for undisclosed fees appearing in checkout price breakdowns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeePolicy {
    RequireApprovalOnUndisclosedFee,
    BlockUndisclosedFees,
}

/// Rate-limiting policy evaluated over a deterministic sliding window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VelocityPolicy {
    pub window_secs: i64,
    pub ask_user_after_requests: usize,
    pub block_after_requests: usize,
}

/// Immutable user-approved spending authorization scope (Mission).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mission {
    pub mission_id: String,
    pub agent_id: String,
    pub purpose: String,
    pub currency: Currency,
    pub max_item_price_paise: u64,
    pub max_total_expenditure_paise: u64,
    pub max_quantity_per_tx: u32,
    pub max_cumulative_quantity: u32,
    pub status: MissionStatus,
    pub version: u64,
    pub verified_merchants_only: bool,
    pub first_time_merchant_requires_approval: bool,
    pub max_price_drift_bps: u32,
    pub fee_policy: FeePolicy,
    pub velocity_policy: VelocityPolicy,
    pub valid_from_unix_ts: i64,
    pub valid_until_unix_ts: i64,
    pub permit_ttl_secs: i64,
    pub require_ap2_evidence: bool,
    #[serde(default)]
    pub require_seller_quote: bool,
}

/// A single item line in a payment authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineItem {
    pub item_id: String,
    pub title: String,
    pub quantity: u32,
    pub unit_price_paise: u64,
}

/// Untrusted payment authorization request submitted by an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub tx_id: String,
    pub idempotency_key: String,
    pub claimed_agent_id: String,
    pub mission_id: String,
    pub expected_mission_version: u64,
    pub merchant_id: String,
    pub checkout_domain: String,
    pub payee_id: String,
    pub currency: Currency,
    pub expected_total_paise: u64,
    pub line_items: Vec<LineItem>,
    pub price_breakdown: PriceBreakdown,
    pub checkout_hash: String,
    /// Optional untrusted timestamp retained solely for request schema compatibility and
    /// idempotency fingerprinting. NEVER used by PAYGUARD as authoritative current time.
    #[serde(default)]
    pub evaluation_unix_ts: Option<i64>,
    pub approval_token: Option<String>,
    pub untrusted_agent_context: Option<String>,
    pub ap2_bundle: Option<Ap2VerificationRequest>,
    #[serde(default)]
    pub seller_quote: Option<SignedSellerQuote>,
}

/// Time-limited, HMAC-signed authorization permit issued solely on ALLOW.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationPermit {
    pub permit_id: String,
    pub tx_id: String,
    pub mission_id: String,
    #[serde(default)]
    pub mission_version: u64,
    #[serde(default)]
    pub mission_digest_hex: String,
    pub agent_id: String,
    pub merchant_id: String,
    pub payee_id: String,
    pub authorized_amount_paise: u64,
    pub currency: Currency,
    pub checkout_hash: String,
    #[serde(default)]
    pub seller_quote_digest_hex: Option<String>,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
    #[serde(default)]
    pub signing_key_id: String,
    pub hmac_tag_hex: String,
}

/// Format a Unix UTC timestamp (seconds) as an ISO-8601 string using `chrono`.
pub fn format_utc_timestamp(unix_ts: i64) -> String {
    chrono::DateTime::from_timestamp(unix_ts, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| format!("{unix_ts} (invalid epoch)"))
}

/// Deterministic decision returned by PAYGUARD for a single evaluation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationResponse {
    pub tx_id: String,
    pub authenticated_agent_id: Option<String>,
    pub claimed_agent_id: String,
    pub mission_id: String,
    pub expected_amount_paise: u64,
    pub requested_amount_paise: u64,
    pub currency: Currency,
    pub merchant_id: String,
    pub checkout_domain: String,
    pub payee_id: String,
    pub decision: Decision,
    pub reason_codes: Vec<ReasonCode>,
    pub permit: Option<AuthorizationPermit>,
    pub is_idempotent_replay: bool,
    pub ap2_verified: Option<bool>,
}
