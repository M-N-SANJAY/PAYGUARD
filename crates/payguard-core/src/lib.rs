//! PAYGUARD Phase 1 deterministic Rust authorization core.
//!
//! All financial calculations use checked integer minor units (paise for INR).
//! Floating-point arithmetic is explicitly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod ap2_bridge;
pub mod ap2_contract;
pub mod auth;
pub mod canonical;
pub mod crypto;
pub mod domain;
pub mod engine;
pub mod evidence;
pub mod fixtures;
pub mod jcs;
pub mod merchant;
pub mod money;
pub mod payment_lifecycle;
pub mod quote;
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
pub use canonical::{
    canonical_bytes, canonical_sha256, canonical_sha256_hex, canonicalize_value,
    CanonicalAgentHttpSigPayloadV1, CanonicalApprovalPayloadV1, CanonicalApprovalPayloadV2,
    CanonicalError, CanonicalMissionPayloadV1, CanonicalMissionPayloadV2, CanonicalPermitPayloadV1,
    CanonicalPermitPayloadV2, CanonicalRequestEnvelopeV1, CanonicalSellerQuotePayloadV1,
    CANONICAL_AGENT_HTTP_SIG_V1, CANONICAL_APPROVAL_V1, CANONICAL_APPROVAL_V2,
    CANONICAL_MISSION_V1, CANONICAL_MISSION_V2, CANONICAL_PERMIT_V1, CANONICAL_PERMIT_V2,
    CANONICAL_REQUEST_V1, CANONICAL_SELLER_QUOTE_V1,
};
pub use crypto::{
    decrypt_aes256_gcm, encrypt_aes256_gcm, generate_csprng_bytes,
    is_forbidden_weak_or_fixture_key, reencrypt_to_active, verify_ed25519_http_request, AADContext,
    CryptoError, EncryptedEnvelope, KeyPurpose, KeyRing, RuntimeKeyConfig, RuntimeMode,
    VersionedSecretKey, AAD_FORMAT_VERSION_V1, AES_GCM_ENVELOPE_VERSION_V1,
};
pub use domain::{
    format_utc_timestamp, AuthorizationPermit, AuthorizationRequest, AuthorizationResponse,
    Decision, FeePolicy, LineItem, Mission, MissionStatus, ReasonCode, VelocityPolicy,
};
pub use engine::{
    trusted_system_unix_ts, AuthoritativeApprovalSnapshot, AuthoritativeEvalInput,
    AuthoritativeEvalOutput, AuthoritativeMerchantSnapshot, AuthoritativeMissionSnapshot,
    AuthorizationEngine,
};
pub use evidence::{
    build_ap2_artifacts, build_evidence_snapshot, extract_sd_jwt_disclosures,
    extract_trust_anchors, verify_vpeb_json, verify_vpeb_ndjson, Ap2ArtifactEvidence,
    Ap2BindingsEvidence, Ap2EvidenceSection, Ap2MandateVcts, Ap2TrustAnchor, CheckDetail,
    CheckStatus, CompletenessStatus, EvidenceSnapshot, EvidenceSnapshotInput, ExternalRiskSummary,
    KeyReferenceEvidence, MerchantSnapshotEvidence, MissionSnapshotEvidence,
    PermitEvidenceSummary, PolicyEvaluationSection, PriceEvidenceSection, RuleDecisionEffect,
    RuleEvalResult, RuleEvaluationRecord, RuleTrace, SigningStatus, SnapshotMerchantRestrictions,
    SnapshotVelocityPolicy, UserDecisionEvidence, VpebVerificationReport, AP2_SPEC_COMMIT,
    AP2_SPEC_VERSION, GENESIS_EVENT_HASH_HEX, POLICY_RULESET_VERSION,
    RULE_10_VELOCITY_AND_RISK, RULE_1_AGENT_AUTHENTICATION, RULE_2_MISSION_VALIDITY,
    RULE_3_PRICE_BREAKDOWN_AND_DRIFT, RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
    RULE_5_QUANTITY_AND_BUDGET, RULE_6_IDEMPOTENCY_PROTECTION, RULE_7_APPROVAL_BINDING,
    RULE_8_PROMPT_INJECTION_RESISTANCE, RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
    VPEB_SCHEMA_VERSION,
};
pub use jcs::{
    rfc8785_canonical_bytes, rfc8785_canonicalize_value, rfc8785_sha256_hex,
    rfc8785_value_sha256_hex, JcsError,
};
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
pub use quote::{
    canonical_seller_quote_bytes, canonical_seller_quote_digest_hex, sign_seller_quote,
    verify_seller_quote, MerchantKeyRecord, MerchantKeyStatus, SellerQuotePayload,
    SignedSellerQuote, VerifiedSellerQuote,
};
pub use risk::{
    DefaultClearRiskEvaluator, ExternalRiskEvidence, ExternalRiskVerdict, RiskContext,
    RiskEvaluator, RiskVerdict, StaticRiskEvaluator, VerifiedExternalRiskEvaluator,
    VerifiedRiskOutcome, DEFAULT_EXTERNAL_RISK_MAX_AGE_SECS,
};
pub use security_suite::{
    run_all_security_tests, run_security_test_group, SecurityTestResult, TestGroup,
};
