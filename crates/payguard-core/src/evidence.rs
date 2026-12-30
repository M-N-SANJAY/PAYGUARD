//! Verifiable Payment Evidence Bundle (VPEB) observational builder and portable verifier.
//!
//! Schema: `payguard.vpeb.v1`
//! - Purely observational: NEVER alters authorization decisions, rules, amounts, permits, or AP2 results.
//! - Zero floating-point arithmetic: all monetary and drift quantities are exact integers.
//! - Preserves original serialized AP2 SD-JWT/JWS artifacts and disclosures verbatim.
//! - Computes RFC 8785 canonicalized SHA-256 digests and verifies lifecycle event chains.
//! - Never reports an unsigned `HASH_ONLY` bundle as digitally signed.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::ap2_bridge::{canonical_ec_jwk_fingerprint, sha256_b64url};
use crate::ap2_contract::{
    Ap2FlowMode, Ap2VerificationRequest, Ap2VerificationResponse, TrustedKeysPayload,
    AP2_CONTRACT_VERSION,
};
use crate::domain::{
    format_utc_timestamp, AuthorizationPermit, AuthorizationRequest, AuthorizationResponse,
    Decision, FeePolicy, LineItem, Mission, MissionStatus, ReasonCode,
};
use crate::engine::{AuthoritativeApprovalSnapshot, AuthoritativeMerchantSnapshot};
use crate::jcs::{rfc8785_sha256_hex, rfc8785_value_sha256_hex};
use crate::money::{evaluate_price_drift, PriceBreakdown};
use crate::risk::ExternalRiskEvidence;

pub const VPEB_SCHEMA_VERSION: &str = "payguard.vpeb.v1";
pub const POLICY_RULESET_VERSION: &str = "payguard.rules.v1";
pub const AP2_SPEC_VERSION: &str = "v0.2";
pub const AP2_SPEC_COMMIT: &str = "e1ea56db72a6385bce3e5c1112b3a56ce60acb43";
pub const GENESIS_EVENT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// Exact rule identifiers matching `AuthorizationEngine` execution order.
pub const RULE_1_AGENT_AUTHENTICATION: &str = "RULE_1_AGENT_AUTHENTICATION";
pub const RULE_2_MISSION_VALIDITY: &str = "RULE_2_MISSION_VALIDITY";
pub const RULE_3_PRICE_BREAKDOWN_AND_DRIFT: &str = "RULE_3_PRICE_BREAKDOWN_AND_DRIFT";
pub const RULE_4_MERCHANT_AND_PAYEE_VERIFICATION: &str = "RULE_4_MERCHANT_AND_PAYEE_VERIFICATION";
pub const RULE_5_QUANTITY_AND_BUDGET: &str = "RULE_5_QUANTITY_AND_BUDGET";
pub const RULE_6_IDEMPOTENCY_PROTECTION: &str = "RULE_6_IDEMPOTENCY_PROTECTION";
pub const RULE_7_APPROVAL_BINDING: &str = "RULE_7_APPROVAL_BINDING";
pub const RULE_8_PROMPT_INJECTION_RESISTANCE: &str = "RULE_8_PROMPT_INJECTION_RESISTANCE";
pub const RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION: &str = "RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION";
pub const RULE_10_VELOCITY_AND_RISK: &str = "RULE_10_VELOCITY_AND_RISK";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleEvalResult {
    Pass,
    Fail,
    NotEvaluated,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleDecisionEffect {
    None,
    Info,
    AskUser,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompletenessStatus {
    Complete,
    Partial,
    Pending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SigningStatus {
    HashOnly,
    Ed25519Signed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvaluationRecord {
    pub rule_id: String,
    pub rule_number: u8,
    pub rule_version: String,
    pub result: RuleEvalResult,
    pub decision_effect: RuleDecisionEffect,
    pub reason_codes: Vec<ReasonCode>,
    pub explanation: String,
    pub evaluated_at: Option<String>,
    pub evidence_refs: Vec<String>,
}

/// Ordered, purely observational trace of Rules 1–10 as executed by `AuthorizationEngine`.
#[derive(Debug, Clone)]
pub struct RuleTrace {
    pub rules: Vec<RuleEvaluationRecord>,
    pub short_circuited: bool,
    pub short_circuit_rule_id: Option<String>,
    evaluated_at: String,
}

impl RuleTrace {
    pub fn new(trusted_now: i64) -> Self {
        let evaluated_at = format_utc_timestamp(trusted_now);
        let defs: [(u8, &str, &str); 10] = [
            (
                1,
                RULE_1_AGENT_AUTHENTICATION,
                "Agent authentication and identity binding",
            ),
            (
                6,
                RULE_6_IDEMPOTENCY_PROTECTION,
                "Idempotency key and request fingerprint check",
            ),
            (
                8,
                RULE_8_PROMPT_INJECTION_RESISTANCE,
                "Untrusted context override marker check",
            ),
            (
                2,
                RULE_2_MISSION_VALIDITY,
                "Mission status, window, version, approval, and currency",
            ),
            (
                3,
                RULE_3_PRICE_BREAKDOWN_AND_DRIFT,
                "Integer price breakdown, fees, and drift check",
            ),
            (
                4,
                RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
                "Merchant domain, verification, payee, and seller quote",
            ),
            (
                5,
                RULE_5_QUANTITY_AND_BUDGET,
                "Per-item, per-tx, and cumulative quantity and budget limits",
            ),
            (
                9,
                RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                "Fail-closed AP2 mandate and receipt verification",
            ),
            (
                10,
                RULE_10_VELOCITY_AND_RISK,
                "Sliding-window velocity and external risk evaluation",
            ),
            (
                7,
                RULE_7_APPROVAL_BINDING,
                "Single-use transaction-bound human approval check",
            ),
        ];
        let rules = defs
            .into_iter()
            .map(|(num, id, desc)| RuleEvaluationRecord {
                rule_id: id.to_string(),
                rule_number: num,
                rule_version: "v1".to_string(),
                result: RuleEvalResult::NotEvaluated,
                decision_effect: RuleDecisionEffect::None,
                reason_codes: Vec::new(),
                explanation: format!("Not evaluated ({desc})."),
                evaluated_at: None,
                evidence_refs: Vec::new(),
            })
            .collect();
        Self {
            rules,
            short_circuited: false,
            short_circuit_rule_id: None,
            evaluated_at,
        }
    }

    pub fn record(
        &mut self,
        rule_id: &str,
        result: RuleEvalResult,
        effect: RuleDecisionEffect,
        reasons: Vec<ReasonCode>,
        explanation: impl Into<String>,
        evidence_refs: Vec<String>,
    ) {
        if let Some(rec) = self.rules.iter_mut().find(|r| r.rule_id == rule_id) {
            rec.result = result;
            rec.decision_effect = effect;
            rec.reason_codes = reasons;
            rec.explanation = explanation.into();
            rec.evaluated_at = if result == RuleEvalResult::NotEvaluated {
                None
            } else {
                Some(self.evaluated_at.clone())
            };
            rec.evidence_refs = evidence_refs;
        }
    }

    pub fn mark_short_circuit(&mut self, rule_id: &str) {
        self.short_circuited = true;
        self.short_circuit_rule_id = Some(rule_id.to_string());
    }

    pub fn evaluated_at(&self) -> &str {
        &self.evaluated_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVelocityPolicy {
    pub window_secs: i64,
    pub ask_user_after_requests: usize,
    pub block_after_requests: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMerchantRestrictions {
    pub verified_merchants_only: bool,
    pub first_time_merchant_requires_approval: bool,
    pub max_price_drift_bps: u32,
    pub fee_policy: FeePolicy,
    pub require_ap2_evidence: bool,
    pub require_seller_quote: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionSnapshotEvidence {
    pub present: bool,
    pub mission_id: String,
    pub mission_version: Option<u64>,
    pub policy_snapshot_digest_sha256: Option<String>,
    pub purpose: Option<String>,
    pub status_at_authorization: Option<MissionStatus>,
    pub approved_at_authorization: Option<bool>,
    pub currency: Option<String>,
    pub max_item_price_paise: Option<u64>,
    pub max_total_expenditure_paise: Option<u64>,
    pub spent_paise_at_authorization: Option<u64>,
    pub held_paise_at_authorization: Option<u64>,
    pub max_quantity_per_tx: Option<u32>,
    pub max_cumulative_quantity: Option<u32>,
    pub qty_bought_at_authorization: Option<u32>,
    pub qty_held_at_authorization: Option<u32>,
    pub velocity_policy: Option<SnapshotVelocityPolicy>,
    pub merchant_restrictions: Option<SnapshotMerchantRestrictions>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub permit_ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReferenceEvidence {
    pub role: String,
    pub key_id: Option<String>,
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantSnapshotEvidence {
    pub merchant_id: String,
    pub display_name: Option<String>,
    pub canonical_domain: Option<String>,
    pub checkout_domain: String,
    pub payee_id: String,
    pub registered_payee_id: Option<String>,
    pub verification_status: String,
    pub previously_paid: Option<bool>,
    pub key_references: Vec<KeyReferenceEvidence>,
    pub seller_quote_id: Option<String>,
    pub seller_quote_digest_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2MandateVcts {
    pub open_checkout_mandate_vct: Option<String>,
    pub checkout_mandate_vct: Option<String>,
    pub open_payment_mandate_vct: Option<String>,
    pub payment_mandate_vct: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2BindingsEvidence {
    pub computed_checkout_hash: Option<String>,
    pub closed_checkout_hash: Option<String>,
    pub payment_transaction_id: Option<String>,
    pub closed_payment_leaf_hash: Option<String>,
    pub open_checkout_sd_hash: Option<String>,
    pub open_payment_conditional_tx_id: Option<String>,
    pub bound_agent_jwk_thumbprint: Option<String>,
    pub receipt_verified: Option<bool>,
    pub receipt_reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2TrustAnchor {
    pub role: String,
    pub kid: Option<String>,
    pub kty: String,
    pub crv: String,
    pub fingerprint_sha256_b64url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2ArtifactEvidence {
    pub role: String,
    pub media_type: String,
    pub serialization: String,
    pub original_content: String,
    pub disclosures: Vec<String>,
    pub sha256_hex: String,
    pub sha256_b64url: String,
    pub verification_result: String,
    pub verified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2EvidenceSection {
    pub present: bool,
    pub protocol: String,
    pub spec_version: String,
    pub spec_commit: String,
    pub adapter_contract_version: String,
    pub flow_mode: Option<Ap2FlowMode>,
    pub verification_status: String,
    pub verified_at: Option<String>,
    pub verification_error_codes: Vec<String>,
    pub mandate_vcts: Option<Ap2MandateVcts>,
    pub bindings: Option<Ap2BindingsEvidence>,
    pub trust_anchors: Vec<Ap2TrustAnchor>,
    pub artifacts: Vec<Ap2ArtifactEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRiskSummary {
    pub policy_version: String,
    pub verdict: String,
    pub tazama_evaluation_id: Option<String>,
    pub tazama_msg_id: Option<String>,
    pub end_to_end_id: Option<String>,
    pub evaluated_at: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationSection {
    pub ruleset_version: String,
    pub engine_decision: Decision,
    pub reason_codes: Vec<ReasonCode>,
    pub short_circuited: bool,
    pub short_circuit_rule_id: Option<String>,
    pub evaluated_at: Option<String>,
    pub rules: Vec<RuleEvaluationRecord>,
    pub external_risk: Option<ExternalRiskSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceEvidenceSection {
    pub currency: String,
    pub original_quoted_amount_minor: u64,
    pub merchant_checkout_amount_minor: u64,
    pub difference_minor: i64,
    pub drift_bps_truncated: Option<u64>,
    pub has_fractional_bps_remainder: Option<bool>,
    pub max_allowed_drift_bps: Option<u32>,
    pub drift_exceeds_threshold: Option<bool>,
    pub breakdown_valid: bool,
    pub has_undisclosed_fees: bool,
    pub checkout_artifact_ref: Option<String>,
    pub seller_quote_id: Option<String>,
    pub seller_quote_digest_sha256: Option<String>,
    pub line_items: Vec<LineItem>,
    pub price_breakdown: Option<PriceBreakdown>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDecisionEvidence {
    pub approval_required: bool,
    pub available_options: Vec<String>,
    pub recorded_action: Option<String>,
    pub authenticated_actor_ref: Option<String>,
    pub approval_id: Option<String>,
    pub decision_timestamp: Option<String>,
    pub decision_outcome: Option<String>,
    pub permit_ref: Option<String>,
    pub consent_proof_note: String,
}

/// Non-secret permit metadata embedded inside an evidence snapshot (NEVER contains `hmac_tag_hex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermitEvidenceSummary {
    pub permit_id: String,
    pub mission_version: u64,
    pub mission_digest_hex: String,
    pub authorized_amount_paise: u64,
    pub currency: String,
    pub checkout_hash: String,
    pub seller_quote_digest_hex: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub signing_key_id: String,
}

/// Immutable authorization-time evidence snapshot produced by Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSnapshot {
    pub schema_version: String,
    pub evaluated_at: String,
    pub evaluated_unix_ts: i64,
    pub request_fingerprint_sha256: String,
    pub idempotency_key: String,
    pub tx_id: String,
    pub claimed_agent_id: String,
    pub authenticated_agent_id: Option<String>,
    pub checkout_hash: String,
    pub tx_quantity: u32,
    pub agent_ap2_jwk_fingerprint: Option<String>,
    pub mission_snapshot: MissionSnapshotEvidence,
    pub merchant_snapshot: MerchantSnapshotEvidence,
    pub ap2_evidence: Ap2EvidenceSection,
    pub policy_evaluation: PolicyEvaluationSection,
    pub price_evidence: PriceEvidenceSection,
    pub user_decision: UserDecisionEvidence,
    pub permit_summary: Option<PermitEvidenceSummary>,
    pub snapshot_digest_sha256: String,
}

/// Inputs passed to the pure observational `build_evidence_snapshot` builder.
pub struct EvidenceSnapshotInput<'a> {
    pub request: &'a AuthorizationRequest,
    pub response: &'a AuthorizationResponse,
    pub request_fingerprint_hex: &'a str,
    pub tx_quantity: u32,
    pub trusted_now: i64,
    pub mission: Option<&'a Mission>,
    pub mission_digest_hex: Option<&'a str>,
    pub mission_approved: Option<bool>,
    pub spent_paise: u64,
    pub held_paise: u64,
    pub qty_bought: u32,
    pub qty_held: u32,
    pub merchant: Option<&'a AuthoritativeMerchantSnapshot>,
    pub agent_ap2_public_jwk: Option<&'a Value>,
    pub approval: Option<&'a AuthoritativeApprovalSnapshot>,
    pub approval_consumed: bool,
    pub ap2_response: Option<&'a Ap2VerificationResponse>,
    pub ap2_verifier_unavailable: bool,
    pub seller_quote_id: Option<&'a str>,
    pub seller_quote_digest_hex: Option<&'a str>,
    pub external_risk: Option<&'a ExternalRiskEvidence>,
    pub rule_trace: RuleTrace,
}

fn sha256_hex_str(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Extract exact verbatim base64url SD-JWT disclosures from a single segment (`issuer~disc1~disc2~[kb_jwt]`).
pub fn extract_sd_jwt_disclosures(segment: &str) -> Vec<String> {
    let parts: Vec<&str> = segment.split('~').collect();
    if parts.len() <= 1 {
        return Vec::new();
    }
    let mut disclosures = Vec::new();
    for part in &parts[1..] {
        if part.is_empty() {
            continue;
        }
        // Key-binding JWTs are 3 dot-separated base64url segments; disclosures never contain '.'.
        if part.contains('.') {
            continue;
        }
        disclosures.push((*part).to_string());
    }
    disclosures
}

fn make_artifact(
    role: &str,
    media_type: &str,
    serialization: &str,
    original_content: &str,
    disclosures: Vec<String>,
    verification_result: &str,
    verified_at: Option<String>,
) -> Ap2ArtifactEvidence {
    Ap2ArtifactEvidence {
        role: role.to_string(),
        media_type: media_type.to_string(),
        serialization: serialization.to_string(),
        original_content: original_content.to_string(),
        disclosures,
        sha256_hex: sha256_hex_str(original_content),
        sha256_b64url: sha256_b64url(original_content),
        verification_result: verification_result.to_string(),
        verified_at,
    }
}

/// Build verbatim AP2 artifact records without modifying or reconstructing any token.
pub fn build_ap2_artifacts(
    ap2_req: &Ap2VerificationRequest,
    verification_status: &str,
    receipt_verified: Option<bool>,
    verified_at: Option<String>,
) -> Vec<Ap2ArtifactEvidence> {
    let mut out = Vec::new();
    let chk_tok = &ap2_req.artifacts.checkout_mandate_token;
    let pay_tok = &ap2_req.artifacts.payment_mandate_token;

    match ap2_req.flow_mode {
        Ap2FlowMode::Direct => {
            out.push(make_artifact(
                "CLOSED_CHECKOUT_MANDATE",
                "application/dc+sd-jwt",
                "COMPACT_SD_JWT",
                chk_tok,
                extract_sd_jwt_disclosures(chk_tok),
                verification_status,
                verified_at.clone(),
            ));
            out.push(make_artifact(
                "CLOSED_PAYMENT_MANDATE",
                "application/dc+sd-jwt",
                "COMPACT_SD_JWT",
                pay_tok,
                extract_sd_jwt_disclosures(pay_tok),
                verification_status,
                verified_at.clone(),
            ));
        }
        Ap2FlowMode::Autonomous => {
            let chk_parts: Vec<&str> = chk_tok.split("~~").collect();
            out.push(make_artifact(
                "CHECKOUT_MANDATE_CHAIN",
                "application/dc+sd-jwt",
                "COMPACT_DSD_JWT_CHAIN",
                chk_tok,
                Vec::new(),
                verification_status,
                verified_at.clone(),
            ));
            if chk_parts.len() == 2 {
                out.push(make_artifact(
                    "OPEN_CHECKOUT_MANDATE",
                    "application/dc+sd-jwt",
                    "COMPACT_SD_JWT",
                    chk_parts[0],
                    extract_sd_jwt_disclosures(chk_parts[0]),
                    verification_status,
                    verified_at.clone(),
                ));
                out.push(make_artifact(
                    "CLOSED_CHECKOUT_MANDATE",
                    "application/dc+sd-jwt",
                    "COMPACT_SD_JWT",
                    chk_parts[1],
                    extract_sd_jwt_disclosures(chk_parts[1]),
                    verification_status,
                    verified_at.clone(),
                ));
            }

            let pay_parts: Vec<&str> = pay_tok.split("~~").collect();
            out.push(make_artifact(
                "PAYMENT_MANDATE_CHAIN",
                "application/dc+sd-jwt",
                "COMPACT_DSD_JWT_CHAIN",
                pay_tok,
                Vec::new(),
                verification_status,
                verified_at.clone(),
            ));
            if pay_parts.len() == 2 {
                out.push(make_artifact(
                    "OPEN_PAYMENT_MANDATE",
                    "application/dc+sd-jwt",
                    "COMPACT_SD_JWT",
                    pay_parts[0],
                    extract_sd_jwt_disclosures(pay_parts[0]),
                    verification_status,
                    verified_at.clone(),
                ));
                out.push(make_artifact(
                    "CLOSED_PAYMENT_MANDATE",
                    "application/dc+sd-jwt",
                    "COMPACT_SD_JWT",
                    pay_parts[1],
                    extract_sd_jwt_disclosures(pay_parts[1]),
                    verification_status,
                    verified_at.clone(),
                ));
            }
        }
    }

    out.push(make_artifact(
        "MERCHANT_CHECKOUT_JWT",
        "application/jwt",
        "COMPACT_JWS",
        &ap2_req.artifacts.checkout_jwt,
        Vec::new(),
        verification_status,
        verified_at.clone(),
    ));

    if let Some(ref receipt_jwt) = ap2_req.artifacts.receipt_jwt {
        let role = if ap2_req.artifacts.is_payment_receipt {
            "PAYMENT_RECEIPT"
        } else {
            "CHECKOUT_RECEIPT"
        };
        let receipt_status = match receipt_verified {
            Some(true) => "VERIFIED",
            Some(false) => "FAILED",
            None => verification_status,
        };
        out.push(make_artifact(
            role,
            "application/jwt",
            "COMPACT_JWS",
            receipt_jwt,
            Vec::new(),
            receipt_status,
            verified_at,
        ));
    }

    out
}

fn push_trust_anchor(out: &mut Vec<Ap2TrustAnchor>, role: &str, jwk_opt: Option<&Value>) {
    let Some(jwk) = jwk_opt else { return };
    // Never include or fingerprint private keys containing `d`.
    let Ok(fp) = canonical_ec_jwk_fingerprint(jwk) else {
        return;
    };
    let kid = jwk
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let kty = jwk
        .get("kty")
        .and_then(|v| v.as_str())
        .unwrap_or("EC")
        .to_string();
    let crv = jwk
        .get("crv")
        .and_then(|v| v.as_str())
        .unwrap_or("P-256")
        .to_string();
    out.push(Ap2TrustAnchor {
        role: role.to_string(),
        kid,
        kty,
        crv,
        fingerprint_sha256_b64url: fp,
    });
}

pub fn extract_trust_anchors(keys: &TrustedKeysPayload) -> Vec<Ap2TrustAnchor> {
    let mut anchors = Vec::new();
    push_trust_anchor(
        &mut anchors,
        "USER_ISSUER",
        Some(&keys.user_issuer_public_jwk),
    );
    push_trust_anchor(
        &mut anchors,
        "AGENT_CONFIRMATION_KEY",
        keys.expected_agent_public_jwk.as_ref(),
    );
    push_trust_anchor(
        &mut anchors,
        "MERCHANT_CHECKOUT_SIGNER",
        keys.merchant_public_jwk.as_ref(),
    );
    push_trust_anchor(
        &mut anchors,
        "RECEIPT_ISSUER",
        keys.receipt_issuer_public_jwk.as_ref(),
    );
    anchors
}

fn permit_to_summary(p: &AuthorizationPermit) -> PermitEvidenceSummary {
    PermitEvidenceSummary {
        permit_id: p.permit_id.clone(),
        mission_version: p.mission_version,
        mission_digest_hex: p.mission_digest_hex.clone(),
        authorized_amount_paise: p.authorized_amount_paise,
        currency: p.currency.as_str().to_string(),
        checkout_hash: p.checkout_hash.clone(),
        seller_quote_digest_hex: p.seller_quote_digest_hex.clone(),
        issued_at: format_utc_timestamp(p.issued_at_unix_ts),
        expires_at: format_utc_timestamp(p.expires_at_unix_ts),
        signing_key_id: p.signing_key_id.clone(),
    }
}

/// Pure observational builder that snapshots exact authorization inputs, rule trace,
/// and AP2 evidence without mutating engine state or decisions.
pub fn build_evidence_snapshot(ctx: EvidenceSnapshotInput<'_>) -> EvidenceSnapshot {
    let evaluated_at = format_utc_timestamp(ctx.trusted_now);

    let mission_snapshot = match ctx.mission {
        Some(m) => MissionSnapshotEvidence {
            present: true,
            mission_id: m.mission_id.clone(),
            mission_version: Some(m.version),
            policy_snapshot_digest_sha256: ctx
                .mission_digest_hex
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            purpose: Some(m.purpose.clone()),
            status_at_authorization: Some(m.status),
            approved_at_authorization: ctx.mission_approved,
            currency: Some(m.currency.as_str().to_string()),
            max_item_price_paise: Some(m.max_item_price_paise),
            max_total_expenditure_paise: Some(m.max_total_expenditure_paise),
            spent_paise_at_authorization: Some(ctx.spent_paise),
            held_paise_at_authorization: Some(ctx.held_paise),
            max_quantity_per_tx: Some(m.max_quantity_per_tx),
            max_cumulative_quantity: Some(m.max_cumulative_quantity),
            qty_bought_at_authorization: Some(ctx.qty_bought),
            qty_held_at_authorization: Some(ctx.qty_held),
            velocity_policy: Some(SnapshotVelocityPolicy {
                window_secs: m.velocity_policy.window_secs,
                ask_user_after_requests: m.velocity_policy.ask_user_after_requests,
                block_after_requests: m.velocity_policy.block_after_requests,
            }),
            merchant_restrictions: Some(SnapshotMerchantRestrictions {
                verified_merchants_only: m.verified_merchants_only,
                first_time_merchant_requires_approval: m.first_time_merchant_requires_approval,
                max_price_drift_bps: m.max_price_drift_bps,
                fee_policy: m.fee_policy,
                require_ap2_evidence: m.require_ap2_evidence,
                require_seller_quote: m.require_seller_quote,
            }),
            valid_from: Some(format_utc_timestamp(m.valid_from_unix_ts)),
            valid_until: Some(format_utc_timestamp(m.valid_until_unix_ts)),
            permit_ttl_secs: Some(m.permit_ttl_secs),
        },
        None => MissionSnapshotEvidence {
            present: false,
            mission_id: ctx.request.mission_id.clone(),
            mission_version: None,
            policy_snapshot_digest_sha256: None,
            purpose: None,
            status_at_authorization: None,
            approved_at_authorization: None,
            currency: None,
            max_item_price_paise: None,
            max_total_expenditure_paise: None,
            spent_paise_at_authorization: None,
            held_paise_at_authorization: None,
            max_quantity_per_tx: None,
            max_cumulative_quantity: None,
            qty_bought_at_authorization: None,
            qty_held_at_authorization: None,
            velocity_policy: None,
            merchant_restrictions: None,
            valid_from: None,
            valid_until: None,
            permit_ttl_secs: None,
        },
    };

    let merchant_snapshot = match ctx.merchant {
        Some(ms) => {
            let mut key_refs = Vec::new();
            for k in &ms.keys {
                let fp = hex::encode(Sha256::digest(k.public_key_bytes));
                key_refs.push(KeyReferenceEvidence {
                    role: "MERCHANT_SELLER_QUOTE_ED25519".to_string(),
                    key_id: Some(k.key_id.clone()),
                    algorithm: "Ed25519".to_string(),
                    fingerprint_sha256: fp,
                });
            }
            if let Some(ref jwk) = ms.merchant.public_jwk {
                if let Ok(fp) = canonical_ec_jwk_fingerprint(jwk) {
                    key_refs.push(KeyReferenceEvidence {
                        role: "MERCHANT_AP2_CHECKOUT_P256".to_string(),
                        key_id: jwk.get("kid").and_then(|v| v.as_str()).map(String::from),
                        algorithm: "ES256".to_string(),
                        fingerprint_sha256: fp,
                    });
                }
            }
            MerchantSnapshotEvidence {
                merchant_id: ctx.request.merchant_id.clone(),
                display_name: Some(ms.merchant.display_name.clone()),
                canonical_domain: Some(ms.merchant.canonical_domain.clone()),
                checkout_domain: ctx.request.checkout_domain.clone(),
                payee_id: ctx.request.payee_id.clone(),
                registered_payee_id: Some(ms.merchant.registered_payee_id.clone()),
                verification_status: format!("{:?}", ms.merchant.verification_status)
                    .to_ascii_uppercase(),
                previously_paid: Some(ms.previously_paid),
                key_references: key_refs,
                seller_quote_id: ctx.seller_quote_id.map(String::from),
                seller_quote_digest_sha256: ctx.seller_quote_digest_hex.map(String::from),
            }
        }
        None => MerchantSnapshotEvidence {
            merchant_id: ctx.request.merchant_id.clone(),
            display_name: None,
            canonical_domain: None,
            checkout_domain: ctx.request.checkout_domain.clone(),
            payee_id: ctx.request.payee_id.clone(),
            registered_payee_id: None,
            verification_status: "NOT_FOUND".to_string(),
            previously_paid: None,
            key_references: Vec::new(),
            seller_quote_id: ctx.seller_quote_id.map(String::from),
            seller_quote_digest_sha256: ctx.seller_quote_digest_hex.map(String::from),
        },
    };

    let ap2_evidence = match &ctx.request.ap2_bundle {
        Some(ap2_req) => {
            let verification_status = if ctx.ap2_verifier_unavailable {
                "VERIFIER_UNAVAILABLE"
            } else if ctx.response.ap2_verified == Some(true) {
                "VERIFIED"
            } else {
                "FAILED"
            };
            let error_codes = ctx
                .ap2_response
                .map(|r| r.error_codes.clone())
                .unwrap_or_default();
            let ev = ctx.ap2_response.and_then(|r| r.extracted_evidence.as_ref());
            let receipt_verified = ev.and_then(|e| e.receipt_verified);
            let verified_ts = if ctx.ap2_verifier_unavailable {
                None
            } else {
                Some(evaluated_at.clone())
            };
            let mandate_vcts = ev.map(|e| Ap2MandateVcts {
                open_checkout_mandate_vct: e.open_checkout_mandate_vct.clone(),
                checkout_mandate_vct: Some(e.checkout_mandate_vct.clone()),
                open_payment_mandate_vct: e.open_payment_mandate_vct.clone(),
                payment_mandate_vct: Some(e.payment_mandate_vct.clone()),
            });
            let bindings = ev.map(|e| Ap2BindingsEvidence {
                computed_checkout_hash: Some(e.computed_checkout_hash.clone()),
                closed_checkout_hash: Some(e.closed_checkout_hash.clone()),
                payment_transaction_id: Some(e.payment_transaction_id.clone()),
                closed_payment_leaf_hash: Some(e.closed_payment_leaf_hash.clone()),
                open_checkout_sd_hash: e.open_checkout_sd_hash.clone(),
                open_payment_conditional_tx_id: e.open_payment_conditional_tx_id.clone(),
                bound_agent_jwk_thumbprint: e.bound_agent_jwk_thumbprint.clone(),
                receipt_verified: e.receipt_verified,
                receipt_reference: e.receipt_reference.clone(),
            });
            Ap2EvidenceSection {
                present: true,
                protocol: "AP2".to_string(),
                spec_version: AP2_SPEC_VERSION.to_string(),
                spec_commit: AP2_SPEC_COMMIT.to_string(),
                adapter_contract_version: AP2_CONTRACT_VERSION.to_string(),
                flow_mode: Some(ap2_req.flow_mode),
                verification_status: verification_status.to_string(),
                verified_at: verified_ts.clone(),
                verification_error_codes: error_codes,
                mandate_vcts,
                bindings,
                trust_anchors: extract_trust_anchors(&ap2_req.trusted_keys),
                artifacts: build_ap2_artifacts(
                    ap2_req,
                    verification_status,
                    receipt_verified,
                    verified_ts,
                ),
            }
        }
        None => Ap2EvidenceSection {
            present: false,
            protocol: "AP2".to_string(),
            spec_version: AP2_SPEC_VERSION.to_string(),
            spec_commit: AP2_SPEC_COMMIT.to_string(),
            adapter_contract_version: AP2_CONTRACT_VERSION.to_string(),
            flow_mode: None,
            verification_status: if ctx.response.ap2_verified == Some(false) {
                "FAILED".to_string()
            } else {
                "NOT_PRESENT".to_string()
            },
            verified_at: None,
            verification_error_codes: Vec::new(),
            mandate_vcts: None,
            bindings: None,
            trust_anchors: Vec::new(),
            artifacts: Vec::new(),
        },
    };

    let breakdown_valid = ctx
        .request
        .price_breakdown
        .validate(&ctx.request.line_items)
        .is_ok();
    let quoted = ctx.request.expected_total_paise;
    let checkout_amt = ctx.request.price_breakdown.final_payable_paise;
    let diff_i128 = i128::from(checkout_amt) - i128::from(quoted);
    let diff_minor =
        i64::try_from(diff_i128).unwrap_or(if diff_i128 < 0 { i64::MIN } else { i64::MAX });
    let max_bps = ctx.mission.map(|m| m.max_price_drift_bps);
    let (drift_bps_truncated, has_frac, drift_exceeds) = match max_bps {
        Some(limit) if quoted > 0 => match evaluate_price_drift(quoted, checkout_amt, limit) {
            Ok(d) => (
                u64::try_from(d.drift_bps_truncated).ok(),
                Some(d.has_fractional_bps_remainder),
                Some(d.exceeds_threshold),
            ),
            Err(_) => (None, None, None),
        },
        _ => (None, None, None),
    };
    let checkout_artifact_ref = if ctx.request.ap2_bundle.is_some() {
        Some("MERCHANT_CHECKOUT_JWT".to_string())
    } else {
        ctx.seller_quote_id.map(|id| format!("SELLER_QUOTE:{id}"))
    };
    let price_evidence = PriceEvidenceSection {
        currency: ctx.request.currency.as_str().to_string(),
        original_quoted_amount_minor: quoted,
        merchant_checkout_amount_minor: checkout_amt,
        difference_minor: diff_minor,
        drift_bps_truncated,
        has_fractional_bps_remainder: has_frac,
        max_allowed_drift_bps: max_bps,
        drift_exceeds_threshold: drift_exceeds,
        breakdown_valid,
        has_undisclosed_fees: ctx.request.price_breakdown.has_undisclosed_fees(),
        checkout_artifact_ref,
        seller_quote_id: ctx.seller_quote_id.map(String::from),
        seller_quote_digest_sha256: ctx.seller_quote_digest_hex.map(String::from),
        line_items: ctx.request.line_items.clone(),
        price_breakdown: Some(ctx.request.price_breakdown.clone()),
    };

    let approval_required = ctx.response.decision == Decision::AskUser || ctx.approval_consumed;
    let available_options = if ctx.response.decision == Decision::AskUser || ctx.approval_consumed {
        vec!["CANCEL".to_string(), "APPROVE_ONCE".to_string()]
    } else {
        Vec::new()
    };
    let (recorded_action, decision_outcome, decision_ts) = if ctx.approval_consumed {
        (
            Some("APPROVE_ONCE".to_string()),
            Some("APPROVED_ONCE".to_string()),
            ctx.approval
                .map(|a| format_utc_timestamp(a.issued_at_unix_ts)),
        )
    } else if ctx.response.decision == Decision::AskUser {
        (None, Some("AWAITING_USER_DECISION".to_string()), None)
    } else {
        (None, None, None)
    };
    let user_decision = UserDecisionEvidence {
        approval_required,
        available_options,
        recorded_action,
        authenticated_actor_ref: None,
        approval_id: ctx
            .approval
            .map(|a| a.approval_id.clone())
            .or_else(|| ctx.request.approval_token.clone()),
        decision_timestamp: decision_ts,
        decision_outcome,
        permit_ref: ctx.response.permit.as_ref().map(|p| p.permit_id.clone()),
        consent_proof_note:
            "Recorded application approval event; not cryptographic proof of non-repudiable user consent."
                .to_string(),
    };

    let ext_risk = ctx.external_risk.map(|er| ExternalRiskSummary {
        policy_version: er.policy_version.clone(),
        verdict: serde_json::to_string(&er.verdict)
            .map(|s| s.trim_matches('"').to_string())
            .unwrap_or_else(|_| format!("{:?}", er.verdict)),
        tazama_evaluation_id: er.tazama_evaluation_id.clone(),
        tazama_msg_id: er.tazama_msg_id.clone(),
        end_to_end_id: er.end_to_end_id.clone(),
        evaluated_at: format_utc_timestamp(er.evaluated_at_unix_ts),
        detail: er.detail.clone(),
    });

    let policy_evaluation = PolicyEvaluationSection {
        ruleset_version: POLICY_RULESET_VERSION.to_string(),
        engine_decision: ctx.response.decision,
        reason_codes: ctx.response.reason_codes.clone(),
        short_circuited: ctx.rule_trace.short_circuited,
        short_circuit_rule_id: ctx.rule_trace.short_circuit_rule_id.clone(),
        evaluated_at: Some(ctx.rule_trace.evaluated_at().to_string()),
        rules: ctx.rule_trace.rules,
        external_risk: ext_risk,
    };

    let agent_ap2_jwk_fp = ctx
        .agent_ap2_public_jwk
        .and_then(|j| canonical_ec_jwk_fingerprint(j).ok());

    let mut snap = EvidenceSnapshot {
        schema_version: VPEB_SCHEMA_VERSION.to_string(),
        evaluated_at,
        evaluated_unix_ts: ctx.trusted_now,
        request_fingerprint_sha256: ctx.request_fingerprint_hex.to_string(),
        idempotency_key: ctx.request.idempotency_key.clone(),
        tx_id: ctx.request.tx_id.clone(),
        claimed_agent_id: ctx.request.claimed_agent_id.clone(),
        authenticated_agent_id: ctx.response.authenticated_agent_id.clone(),
        checkout_hash: ctx.request.checkout_hash.clone(),
        tx_quantity: ctx.tx_quantity,
        agent_ap2_jwk_fingerprint: agent_ap2_jwk_fp,
        mission_snapshot,
        merchant_snapshot,
        ap2_evidence,
        policy_evaluation,
        price_evidence,
        user_decision,
        permit_summary: ctx.response.permit.as_ref().map(permit_to_summary),
        snapshot_digest_sha256: String::new(),
    };

    // Compute RFC 8785 digest excluding `snapshot_digest_sha256`.
    if let Ok(mut val) = serde_json::to_value(&snap) {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("snapshot_digest_sha256");
        }
        if let Ok(digest) = rfc8785_value_sha256_hex(&val) {
            snap.snapshot_digest_sha256 = digest;
        }
    }

    snap
}

// ── Portable VPEB Verifier (CLI & Library) ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotPerformed,
    UnverifiedTrustAnchor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDetail {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpebVerificationReport {
    pub valid: bool,
    pub bundle_id: Option<String>,
    pub permit_id: Option<String>,
    pub tx_id: Option<String>,
    pub schema_version: Option<String>,
    pub signing_status: Option<String>,
    pub completeness_status: Option<String>,
    pub missing_artifacts: Vec<String>,
    pub checks: Vec<CheckDetail>,
    pub errors: Vec<String>,
}

fn is_valid_rfc3339_utc(s: &str) -> bool {
    s.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn check_event_chain(events: &[Value], integrity: &Map<String, Value>) -> CheckDetail {
    let mut prev_expected = GENESIS_EVENT_HASH_HEX.to_string();
    let mut last_hash: Option<String> = None;

    for (idx, ev_val) in events.iter().enumerate() {
        let Some(ev_obj) = ev_val.as_object() else {
            return CheckDetail {
                name: "event_hash_chain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("event at index {idx} is not a JSON object"),
            };
        };
        let want_seq = (idx + 1) as u64;
        let got_seq = ev_obj.get("sequence_number").and_then(|v| v.as_u64());
        if got_seq != Some(want_seq) {
            return CheckDetail {
                name: "event_hash_chain".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "sequence mismatch at index {idx}: expected {want_seq}, got {got_seq:?}"
                ),
            };
        }
        let prev_hash = ev_obj
            .get("prev_event_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if prev_hash != prev_expected {
            return CheckDetail {
                name: "event_hash_chain".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "broken chain at sequence {want_seq}: expected prev_event_hash={prev_expected}, got={prev_hash}"
                ),
            };
        }
        let recorded_hash = ev_obj
            .get("event_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !is_hex_len(recorded_hash, 64) {
            return CheckDetail {
                name: "event_hash_chain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("invalid event_hash format at sequence {want_seq}"),
            };
        }
        let mut without_hash = ev_obj.clone();
        without_hash.remove("event_hash");
        let computed = match rfc8785_sha256_hex(&without_hash) {
            Ok(h) => h,
            Err(e) => {
                return CheckDetail {
                    name: "event_hash_chain".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("canonicalization failed at event {want_seq}: {e}"),
                };
            }
        };
        if computed != recorded_hash {
            return CheckDetail {
                name: "event_hash_chain".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "event hash mismatch at sequence {want_seq}: computed {computed}, recorded {recorded_hash}"
                ),
            };
        }
        prev_expected = recorded_hash.to_string();
        last_hash = Some(recorded_hash.to_string());
    }

    let declared_len = integrity.get("event_chain_length").and_then(|v| v.as_u64());
    if declared_len != Some(events.len() as u64) {
        return CheckDetail {
            name: "event_hash_chain".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "integrity.event_chain_length mismatch: declared {declared_len:?}, actual {}",
                events.len()
            ),
        };
    }

    let declared_head = integrity
        .get("event_chain_head_hash")
        .and_then(|v| v.as_str());
    if declared_head != last_hash.as_deref() {
        return CheckDetail {
            name: "event_hash_chain".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "integrity.event_chain_head_hash mismatch: declared {declared_head:?}, computed {last_hash:?}"
            ),
        };
    }

    CheckDetail {
        name: "event_hash_chain".to_string(),
        status: CheckStatus::Pass,
        detail: format!(
            "Verified {} sequential event(s) via RFC 8785 SHA-256 chain.",
            events.len()
        ),
    }
}

/// Independently verify one serialized `payguard.vpeb.v1` JSON document.
pub fn verify_vpeb_json(
    raw: &str,
    trusted_ed25519_pub_hex: Option<&str>,
) -> VpebVerificationReport {
    let mut report = VpebVerificationReport {
        valid: false,
        bundle_id: None,
        permit_id: None,
        tx_id: None,
        schema_version: None,
        signing_status: None,
        completeness_status: None,
        missing_artifacts: Vec::new(),
        checks: Vec::new(),
        errors: Vec::new(),
    };

    let root_val: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            report.errors.push(format!("invalid JSON: {e}"));
            report.checks.push(CheckDetail {
                name: "schema_version".to_string(),
                status: CheckStatus::Fail,
                detail: format!("JSON parse failed: {e}"),
            });
            return report;
        }
    };

    let Some(root_obj) = root_val.as_object() else {
        report
            .errors
            .push("root VPEB document must be a JSON object".to_string());
        return report;
    };

    report.bundle_id = root_obj
        .get("bundle_id")
        .and_then(|v| v.as_str())
        .map(String::from);
    report.schema_version = root_obj
        .get("schema_version")
        .and_then(|v| v.as_str())
        .map(String::from);

    // 1. Schema version and required structure
    let mut schema_ok = true;
    if report.schema_version.as_deref() != Some(VPEB_SCHEMA_VERSION) {
        schema_ok = false;
        report.errors.push(format!(
            "unsupported schema_version: expected '{VPEB_SCHEMA_VERSION}', got {:?}",
            report.schema_version
        ));
    }
    let gen_at = root_obj.get("generated_at").and_then(|v| v.as_str());
    if !gen_at.map(is_valid_rfc3339_utc).unwrap_or(false) {
        schema_ok = false;
        report.errors.push(
            "generated_at must be a valid RFC 3339 UTC timestamp ending with 'Z'".to_string(),
        );
    }
    let Some(ev_obj) = root_obj.get("evidence").and_then(|v| v.as_object()) else {
        report
            .errors
            .push("missing required 'evidence' object".to_string());
        report.checks.push(CheckDetail {
            name: "schema_version".to_string(),
            status: CheckStatus::Fail,
            detail: "missing required 'evidence' object".to_string(),
        });
        return report;
    };
    let required_sections = [
        "transaction",
        "participants",
        "mission",
        "ap2_evidence",
        "policy_evaluation",
        "price_evidence",
        "user_decision",
        "provider_lifecycle",
        "completeness",
    ];
    for sec in required_sections {
        if !ev_obj.get(sec).map(|v| v.is_object()).unwrap_or(false) {
            schema_ok = false;
            report
                .errors
                .push(format!("missing or invalid evidence section '{sec}'"));
        }
    }
    if let Some(tx) = ev_obj.get("transaction").and_then(|v| v.as_object()) {
        report.permit_id = tx
            .get("permit_id")
            .and_then(|v| v.as_str())
            .map(String::from);
        report.tx_id = tx.get("tx_id").and_then(|v| v.as_str()).map(String::from);
        match tx.get("amount_minor") {
            Some(v) if v.as_u64().is_some() => {}
            _ => {
                schema_ok = false;
                report
                    .errors
                    .push("transaction.amount_minor must be a non-negative integer".to_string());
            }
        }
    }
    let Some(integrity) = root_obj.get("integrity").and_then(|v| v.as_object()) else {
        report
            .errors
            .push("missing required 'integrity' object".to_string());
        report.checks.push(CheckDetail {
            name: "schema_version".to_string(),
            status: CheckStatus::Fail,
            detail: "missing required 'integrity' object".to_string(),
        });
        return report;
    };
    report.checks.push(CheckDetail {
        name: "schema_version".to_string(),
        status: if schema_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: if schema_ok {
            format!("Valid schema '{VPEB_SCHEMA_VERSION}' with required sections A-I.")
        } else {
            "Schema validation failed; see errors.".to_string()
        },
    });

    // 2. RFC 8785 canonicalization & payload digest
    let mut payload_without_integrity = Map::new();
    for (k, v) in root_obj {
        if k != "integrity" {
            payload_without_integrity.insert(k.clone(), v.clone());
        }
    }
    let declared_digest = integrity
        .get("payload_digest_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let digest_check = match rfc8785_sha256_hex(&payload_without_integrity) {
        Ok(computed) => {
            if computed == declared_digest && is_hex_len(declared_digest, 64) {
                report.checks.push(CheckDetail {
                    name: "rfc8785_canonicalization".to_string(),
                    status: CheckStatus::Pass,
                    detail: "Payload canonicalized using RFC 8785 (integer-only).".to_string(),
                });
                CheckDetail {
                    name: "bundle_digest_sha256".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("SHA-256 matches {computed}."),
                }
            } else {
                report.errors.push(format!(
                    "payload_digest_sha256 mismatch: computed {computed}, declared {declared_digest}"
                ));
                report.checks.push(CheckDetail {
                    name: "rfc8785_canonicalization".to_string(),
                    status: CheckStatus::Pass,
                    detail: "Payload canonicalized using RFC 8785.".to_string(),
                });
                CheckDetail {
                    name: "bundle_digest_sha256".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("Expected {declared_digest}, computed {computed}."),
                }
            }
        }
        Err(e) => {
            report
                .errors
                .push(format!("RFC 8785 canonicalization failed: {e}"));
            report.checks.push(CheckDetail {
                name: "rfc8785_canonicalization".to_string(),
                status: CheckStatus::Fail,
                detail: e.to_string(),
            });
            CheckDetail {
                name: "bundle_digest_sha256".to_string(),
                status: CheckStatus::Fail,
                detail: "Skipped because canonicalization failed.".to_string(),
            }
        }
    };
    report.checks.push(digest_check);

    // 3. AP2 original artifact hashes
    let artifacts = ev_obj
        .get("ap2_evidence")
        .and_then(|v| v.get("artifacts"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if artifacts.is_empty() {
        report.checks.push(CheckDetail {
            name: "artifact_hashes".to_string(),
            status: CheckStatus::NotPerformed,
            detail: "No AP2 artifacts present in bundle.".to_string(),
        });
    } else {
        let mut bad = Vec::new();
        for (i, art) in artifacts.iter().enumerate() {
            let role = art
                .get("role")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN");
            let content = art
                .get("original_content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let want_hex = art.get("sha256_hex").and_then(|v| v.as_str()).unwrap_or("");
            let want_b64 = art
                .get("sha256_b64url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let got_hex = sha256_hex_str(content);
            let got_b64 = sha256_b64url(content);
            if got_hex != want_hex || got_b64 != want_b64 {
                bad.push(format!("artifact[{i}] ({role}) hash mismatch"));
            }
        }
        if bad.is_empty() {
            report.checks.push(CheckDetail {
                name: "artifact_hashes".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "Verified SHA-256 digests for {} AP2 artifact(s).",
                    artifacts.len()
                ),
            });
        } else {
            for msg in &bad {
                report.errors.push(msg.clone());
            }
            report.checks.push(CheckDetail {
                name: "artifact_hashes".to_string(),
                status: CheckStatus::Fail,
                detail: bad.join("; "),
            });
        }
    }

    // 4. Lifecycle event hash chain
    let events = ev_obj
        .get("provider_lifecycle")
        .and_then(|v| v.get("events"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let chain_detail = check_event_chain(&events, integrity);
    if chain_detail.status == CheckStatus::Fail {
        report.errors.push(chain_detail.detail.clone());
    }
    report.checks.push(chain_detail);

    // 5. Digital signature check (NEVER reports HASH_ONLY as Pass!)
    let sig_status = integrity
        .get("signing_status")
        .and_then(|v| v.as_str())
        .unwrap_or("HASH_ONLY");
    report.signing_status = Some(sig_status.to_string());
    let sig_obj = integrity.get("signature").and_then(|v| v.as_object());
    let sig_check = match (sig_status, sig_obj) {
        ("HASH_ONLY", None) => CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::NotPerformed,
            detail: "UNSIGNED / HASH_ONLY: bundle carries SHA-256 integrity digest only, no digital signature.".to_string(),
        },
        ("ED25519_SIGNED", Some(sig)) => {
            verify_ed25519_signature(sig, declared_digest, trusted_ed25519_pub_hex)
        }
        _ => {
            report
                .errors
                .push("inconsistent signing_status and signature object".to_string());
            CheckDetail {
                name: "digital_signature".to_string(),
                status: CheckStatus::Fail,
                detail: "Inconsistent signing_status / signature envelope.".to_string(),
            }
        }
    };
    if sig_check.status == CheckStatus::Fail {
        report.errors.push(sig_check.detail.clone());
    }
    report.checks.push(sig_check);

    // 6. Completeness summary
    if let Some(comp) = ev_obj.get("completeness").and_then(|v| v.as_object()) {
        report.completeness_status = comp
            .get("status")
            .and_then(|v| v.as_str())
            .map(String::from);
        if let Some(missing) = comp.get("missing_artifacts").and_then(|v| v.as_array()) {
            for item in missing {
                if let Some(cat) = item.get("category").and_then(|v| v.as_str()) {
                    report.missing_artifacts.push(cat.to_string());
                }
            }
        }
    }
    report.checks.push(CheckDetail {
        name: "completeness".to_string(),
        status: CheckStatus::Pass,
        detail: format!(
            "Completeness status: {} ({} missing artifact(s)).",
            report.completeness_status.as_deref().unwrap_or("UNKNOWN"),
            report.missing_artifacts.len()
        ),
    });

    report.valid =
        !report.checks.iter().any(|c| c.status == CheckStatus::Fail) && report.errors.is_empty();
    report
}

fn verify_ed25519_signature(
    sig: &Map<String, Value>,
    declared_digest_hex: &str,
    trusted_pub_hex: Option<&str>,
) -> CheckDetail {
    let alg = sig.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    if alg != "Ed25519" {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: format!("unsupported signature algorithm '{alg}'"),
        };
    }
    let pub_hex = sig
        .get("public_key_hex")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sig_hex = sig
        .get("signature_hex")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let key_id = sig
        .get("key_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let (Ok(digest_bytes), Ok(pub_bytes), Ok(sig_bytes)) = (
        hex::decode(declared_digest_hex),
        hex::decode(pub_hex),
        hex::decode(sig_hex),
    ) else {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: "invalid hex encoding in signature envelope".to_string(),
        };
    };
    if let Some(expected_pub) = trusted_pub_hex {
        if !expected_pub.eq_ignore_ascii_case(pub_hex) {
            return CheckDetail {
                name: "digital_signature".to_string(),
                status: CheckStatus::Fail,
                detail: format!("embedded public key does not match trusted key ({key_id})"),
            };
        }
    }
    let Ok(pub_arr): Result<[u8; 32], _> = pub_bytes.try_into() else {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: "Ed25519 public key must be 32 bytes".to_string(),
        };
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: "Ed25519 signature must be 64 bytes".to_string(),
        };
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) else {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: "invalid Ed25519 public key bytes".to_string(),
        };
    };
    let signature = Signature::from_bytes(&sig_arr);
    if vk.verify(&digest_bytes, &signature).is_err() {
        return CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Fail,
            detail: format!("Ed25519 signature verification failed for key_id={key_id}"),
        };
    }

    if trusted_pub_hex.is_some() {
        CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "Verified Ed25519 signature against trusted public key (key_id={key_id})."
            ),
        }
    } else {
        CheckDetail {
            name: "digital_signature".to_string(),
            status: CheckStatus::UnverifiedTrustAnchor,
            detail: format!(
                "Ed25519 signature mathematically valid for embedded key_id={key_id}, but no external trusted public key was supplied."
            ),
        }
    }
}

/// Independently verify every record in a multi-line VPEB NDJSON stream.
pub fn verify_vpeb_ndjson(
    raw: &str,
    trusted_ed25519_pub_hex: Option<&str>,
) -> Vec<VpebVerificationReport> {
    let mut reports = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        reports.push(verify_vpeb_json(trimmed, trusted_ed25519_pub_hex));
    }
    reports
}
