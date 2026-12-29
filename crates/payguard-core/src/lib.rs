//! PAYGUARD Phase 1 deterministic Rust authorization core.
//!
//! All financial calculations use checked integer minor units (paise for INR).
//! Floating-point arithmetic is explicitly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod ap2_bridge;
pub mod ap2_contract;
pub mod auth;
pub mod domain;
pub mod engine;
pub mod fixtures;
pub mod merchant;
pub mod money;
pub mod payment_lifecycle;
pub mod risk;
pub mod security_suite;

pub use ap2_bridge::{
    canonical_ec_jwk_fingerprint, compute_closed_mandate_leaf_hash, sha256_b64url,
    validate_ap2_response_and_claims, Ap2Verifier, PythonSubprocessVerifier, StaticAp2Verifier,
    VerifiedAp2Bindings,
};
pub use ap2_contract::{
    Ap2ArtifactsPayload, Ap2FlowMode, Ap2VerificationRequest, Ap2VerificationResponse,
    TrustedKeysPayload, VerifiedAp2Evidence, VerifiedLineItem, VerifiedTotalEntry,
    AP2_CONTRACT_VERSION,
};
pub use auth::{
    AgentCredential, AgentRecord, AgentRegistry, ApprovalRegistry, HumanUserCredential,
    PrincipalRole, UserApprovalRecord,
};
pub use domain::{
    format_utc_timestamp, AuthorizationPermit, AuthorizationRequest, AuthorizationResponse,
    Decision, FeePolicy, LineItem, Mission, MissionStatus, ReasonCode, VelocityPolicy,
};
pub use engine::{trusted_system_unix_ts, AuthorizationEngine};
pub use merchant::{
    canonicalize_domain, DomainError, MerchantHistoryRegistry, MerchantRecord, MerchantRegistry,
    MerchantVerificationStatus,
};
pub use money::{
    evaluate_price_drift, format_minor_units, BreakdownError, Currency, DriftEvaluation, FeeEntry,
    MoneyError, PriceBreakdown,
};
pub use payment_lifecycle::{
    ExecutionResult, PermitState, SimulatedPaymentProvider, SimulatedProviderMode,
};
pub use risk::{
    DefaultClearRiskEvaluator, RiskContext, RiskEvaluator, RiskVerdict, StaticRiskEvaluator,
};
pub use security_suite::{
    run_all_security_tests, run_security_test_group, SecurityTestResult, TestGroup,
};
