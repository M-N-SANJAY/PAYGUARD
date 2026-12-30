//! Deterministic PAYGUARD authorization engine enforcing Rules 1 through 10
//! and managing permit lifecycle, spend reservations, idempotency, velocity, and
//! in-memory single-use AP2 Payment Mandate consumption.
//!
//! NOTE: All registries here are in-memory for Phase 1. Durable atomic single-use
//! mandate consumption, idempotency, and ledger persistence must move to PostgreSQL
//! with atomic transactions before production use.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::ap2_bridge::{validate_ap2_response_and_claims, Ap2Verifier, VerifiedAp2Bindings};
use crate::auth::{
    AgentCredential, AgentRegistry, ApprovalBindingParams, ApprovalRegistry, HumanUserCredential,
    PrincipalRole,
};
use crate::canonical::{
    canonical_bytes, canonical_sha256_hex, CanonicalApprovalPayloadV2, CanonicalPermitPayloadV1,
    CanonicalPermitPayloadV2, CanonicalRequestEnvelopeV1, CANONICAL_APPROVAL_V2,
    CANONICAL_PERMIT_V1, CANONICAL_PERMIT_V2, CANONICAL_REQUEST_V1,
};
use crate::crypto::{KeyPurpose, KeyRing, RuntimeKeyConfig, VersionedSecretKey};
use crate::domain::{
    AuthorizationPermit, AuthorizationRequest, AuthorizationResponse, Decision, FeePolicy, Mission,
    MissionStatus, ReasonCode,
};
use crate::evidence::{
    build_evidence_snapshot, EvidenceSnapshot, EvidenceSnapshotInput, RuleDecisionEffect,
    RuleEvalResult, RuleTrace, RULE_10_VELOCITY_AND_RISK, RULE_1_AGENT_AUTHENTICATION,
    RULE_2_MISSION_VALIDITY, RULE_3_PRICE_BREAKDOWN_AND_DRIFT,
    RULE_4_MERCHANT_AND_PAYEE_VERIFICATION, RULE_5_QUANTITY_AND_BUDGET,
    RULE_6_IDEMPOTENCY_PROTECTION, RULE_7_APPROVAL_BINDING, RULE_8_PROMPT_INJECTION_RESISTANCE,
    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
};
use crate::merchant::{
    canonicalize_domain, MerchantHistoryRegistry, MerchantRecord, MerchantRegistry,
    MerchantVerificationStatus,
};
use crate::money::{checked_add, checked_sub, evaluate_price_drift, Currency};
use crate::payment_lifecycle::{
    ExecutionResult, PermitState, SimulatedPaymentProvider, SimulatedProviderOutcome,
};
use crate::quote::{verify_seller_quote, MerchantKeyRecord};
use crate::risk::{
    DefaultClearRiskEvaluator, ExternalRiskEvidence, RiskContext, RiskEvaluator, RiskVerdict,
    VerifiedExternalRiskEvaluator, VerifiedRiskOutcome,
};
use serde::{Deserialize, Serialize};

/// Obtain current UTC Unix timestamp (seconds) from the trusted host clock.
/// Fails closed if the host clock is pre-epoch or overflows `i64`.
pub fn trusted_system_unix_ts() -> Result<i64, ReasonCode> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ReasonCode::InvalidTrustedClock)?;
    i64::try_from(duration.as_secs()).map_err(|_| ReasonCode::InvalidTrustedClock)
}

/// Cumulative spending and quantity ledger tracked per Mission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MissionSpendLedger {
    pub previously_spent_paise: u64,
    pub currently_reserved_paise: u64,
    pub spent_quantity: u32,
    pub reserved_quantity: u32,
}

/// Authoritative Mission state snapshot loaded from PostgreSQL inside a locked transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeMissionSnapshot {
    pub mission: Mission,
    pub canonical_digest_hex: String,
    pub approved: bool,
    pub spent_paise: u64,
    pub held_paise: u64,
    pub qty_bought: u32,
    pub qty_held: u32,
}

/// Authoritative Merchant & key registry snapshot loaded from PostgreSQL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeMerchantSnapshot {
    pub merchant: MerchantRecord,
    pub keys: Vec<MerchantKeyRecord>,
    pub previously_paid: bool,
    #[serde(default)]
    pub status_active: bool,
}

/// Authoritative transaction-bound human approval snapshot loaded from PostgreSQL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeApprovalSnapshot {
    pub approval_id: String,
    pub mission_id: String,
    pub mission_version: u64,
    pub mission_digest_hex: String,
    pub tx_id: String,
    pub checkout_hash: String,
    pub merchant_id: String,
    pub payee_id: String,
    pub amount_paise: u64,
    pub currency: Currency,
    pub signing_key_id: String,
    pub hmac_tag_hex: String,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
    pub consumed: bool,
    pub voided: bool,
}

/// Input to stateless PostgreSQL-authoritative evaluation inside Rust.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeEvalInput {
    pub authenticated_agent_id: String,
    #[serde(default)]
    pub agent_ap2_public_jwk: Option<serde_json::Value>,
    pub mission: Option<AuthoritativeMissionSnapshot>,
    pub merchant: Option<AuthoritativeMerchantSnapshot>,
    pub approval: Option<AuthoritativeApprovalSnapshot>,
    #[serde(default)]
    pub recent_attempt_timestamps: Vec<i64>,
    #[serde(default)]
    pub ap2_leaf_already_consumed: bool,
    #[serde(default)]
    pub external_risk: Option<ExternalRiskEvidence>,
    #[serde(default)]
    pub require_external_risk: bool,
    pub request: AuthorizationRequest,
}

/// Output from stateless PostgreSQL-authoritative evaluation inside Rust.
/// The Go gateway persists these results atomically inside its locked PostgreSQL transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeEvalOutput {
    pub response: AuthorizationResponse,
    pub request_fingerprint_hex: String,
    pub tx_quantity: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ap2_closed_leaf_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seller_quote_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seller_quote_digest_hex: Option<String>,
    pub approval_consumed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permit_canonical_digest_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permit_hmac_tag_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permit_signing_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_snapshot: Option<EvidenceSnapshot>,
}

#[derive(Debug, Clone)]
struct IdempotencyEntry {
    request_fingerprint_hex: String,
    response: AuthorizationResponse,
}

#[derive(Debug, Clone)]
struct PermitRecord {
    permit: AuthorizationPermit,
    state: PermitState,
    quantity: u32,
    retry_prohibited: bool,
}

#[derive(Debug)]
struct EvalState {
    decision: Decision,
    block_reasons: Vec<ReasonCode>,
    ask_reasons: Vec<ReasonCode>,
    info_reasons: Vec<ReasonCode>,
    ap2_verified: Option<bool>,
}

impl EvalState {
    fn new() -> Self {
        Self {
            decision: Decision::Allow,
            block_reasons: Vec::new(),
            ask_reasons: Vec::new(),
            info_reasons: Vec::new(),
            ap2_verified: None,
        }
    }

    fn add_block(&mut self, code: ReasonCode) {
        self.decision = Decision::Block;
        if !self.block_reasons.contains(&code) {
            self.block_reasons.push(code);
        }
    }

    fn add_ask(&mut self, code: ReasonCode) {
        if self.decision < Decision::AskUser {
            self.decision = Decision::AskUser;
        }
        if !self.ask_reasons.contains(&code) {
            self.ask_reasons.push(code);
        }
    }
}

/// Stateful deterministic authorization engine (in-memory for Phase 1; no database yet).
pub struct AuthorizationEngine {
    permit_keyring: KeyRing,
    missions: BTreeMap<String, Mission>,
    pub agents: AgentRegistry,
    pub merchants: MerchantRegistry,
    pub merchant_history: MerchantHistoryRegistry,
    pub approvals: ApprovalRegistry,
    spend_ledgers: HashMap<String, MissionSpendLedger>,
    idempotency: HashMap<(String, String), IdempotencyEntry>,
    velocity_windows: HashMap<(String, String), VecDeque<i64>>,
    permits: HashMap<String, PermitRecord>,
    consumed_ap2_payment_leaf_hashes: HashSet<String>,
    risk_evaluator: Box<dyn RiskEvaluator>,
    ap2_verifier: Option<Box<dyn Ap2Verifier>>,
}

impl AuthorizationEngine {
    /// Construct a deterministic test/fixture authorization engine.
    /// Runtime processes MUST use `AuthorizationEngine::new_runtime`.
    pub fn new(
        agent_auth_key: [u8; 32],
        approval_signing_key: [u8; 32],
        permit_signing_key: [u8; 32],
        human_user_id: impl Into<String>,
        human_secret_token: &str,
    ) -> Self {
        let permit_key = VersionedSecretKey::new("test-permit-v1", 1, permit_signing_key)
            .expect("static test key_id and version are valid");
        Self {
            permit_keyring: KeyRing::from_single_key(KeyPurpose::PermitSigningHmac, permit_key),
            missions: BTreeMap::new(),
            agents: AgentRegistry::new(agent_auth_key),
            merchants: MerchantRegistry::new(),
            merchant_history: MerchantHistoryRegistry::new(),
            approvals: ApprovalRegistry::new(
                approval_signing_key,
                human_user_id,
                human_secret_token,
            ),
            spend_ledgers: HashMap::new(),
            idempotency: HashMap::new(),
            velocity_windows: HashMap::new(),
            permits: HashMap::new(),
            consumed_ap2_payment_leaf_hashes: HashSet::new(),
            risk_evaluator: Box::new(DefaultClearRiskEvaluator),
            ap2_verifier: None,
        }
    }

    /// Construct a runtime authorization engine with validated CSPRNG/env-loaded keys
    /// and ZERO hardcoded credentials, test users, or test agents.
    pub fn new_runtime(keys: RuntimeKeyConfig) -> Self {
        Self {
            permit_keyring: keys.permit_signing_keys,
            missions: BTreeMap::new(),
            agents: AgentRegistry::new_with_keyring(keys.agent_auth_keys),
            merchants: MerchantRegistry::new(),
            merchant_history: MerchantHistoryRegistry::new(),
            approvals: ApprovalRegistry::new_runtime(keys.approval_signing_keys),
            spend_ledgers: HashMap::new(),
            idempotency: HashMap::new(),
            velocity_windows: HashMap::new(),
            permits: HashMap::new(),
            consumed_ap2_payment_leaf_hashes: HashSet::new(),
            risk_evaluator: Box::new(DefaultClearRiskEvaluator),
            ap2_verifier: None,
        }
    }

    pub fn active_permit_key_id(&self) -> &str {
        &self.permit_keyring.active().key_id
    }

    pub fn with_risk_evaluator(mut self, evaluator: Box<dyn RiskEvaluator>) -> Self {
        self.risk_evaluator = evaluator;
        self
    }

    pub fn with_ap2_verifier(mut self, verifier: Box<dyn Ap2Verifier>) -> Self {
        self.ap2_verifier = Some(verifier);
        self
    }

    pub fn register_mission(&mut self, mission: Mission) {
        self.spend_ledgers
            .entry(mission.mission_id.clone())
            .or_default();
        self.missions.insert(mission.mission_id.clone(), mission);
    }

    pub fn get_mission(&self, mission_id: &str) -> Option<&Mission> {
        self.missions.get(mission_id)
    }

    pub fn list_missions(&self) -> Vec<&Mission> {
        self.missions.values().collect()
    }

    pub fn get_spend_ledger(&self, mission_id: &str) -> MissionSpendLedger {
        self.spend_ledgers
            .get(mission_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn get_permit_state(&self, permit_id: &str) -> Option<PermitState> {
        self.permits.get(permit_id).map(|p| p.state)
    }

    /// Return whether an AP2 closed Payment Mandate leaf hash has been consumed.
    pub fn is_ap2_mandate_consumed(&self, closed_payment_leaf_hash: &str) -> bool {
        self.consumed_ap2_payment_leaf_hashes
            .contains(closed_payment_leaf_hash)
    }

    /// Revoke a Mission immediately (privileged human action).
    pub fn revoke_mission(
        &mut self,
        approver: &HumanUserCredential,
        mission_id: &str,
    ) -> Result<(), ReasonCode> {
        self.approvals.verify_human_approver(approver)?;
        let mission = self
            .missions
            .get_mut(mission_id)
            .ok_or(ReasonCode::MissionNotFound)?;
        mission.status = MissionStatus::Revoked;
        mission.version = mission.version.saturating_add(1);
        Ok(())
    }

    /// Attempt to mutate Mission spending limits. Agents are strictly prohibited.
    pub fn attempt_modify_mission_limits(
        &mut self,
        role: PrincipalRole,
        approver: Option<&HumanUserCredential>,
        mission_id: &str,
        new_max_item_price_paise: u64,
        new_max_total_paise: u64,
    ) -> Result<(), ReasonCode> {
        if role != PrincipalRole::HumanUser {
            return Err(ReasonCode::UnauthorizedMissionModification);
        }
        let cred = approver.ok_or(ReasonCode::UnauthorizedApprover)?;
        self.approvals.verify_human_approver(cred)?;

        let mission = self
            .missions
            .get_mut(mission_id)
            .ok_or(ReasonCode::MissionNotFound)?;
        mission.max_item_price_paise = new_max_item_price_paise;
        mission.max_total_expenditure_paise = new_max_total_paise;
        mission.version = mission.version.saturating_add(1);
        Ok(())
    }

    /// Issue a single-use human approval bound to an exact transaction.
    pub fn issue_user_approval(
        &mut self,
        approver: &HumanUserCredential,
        params: ApprovalBindingParams,
    ) -> Result<String, ReasonCode> {
        self.approvals.issue_user_approval(approver, params)
    }

    /// Evaluate a payment authorization request using the trusted host system clock.
    pub fn evaluate_now(
        &mut self,
        credential: &AgentCredential,
        req: &AuthorizationRequest,
    ) -> AuthorizationResponse {
        match trusted_system_unix_ts() {
            Ok(now) => self.evaluate_at(credential, req, now),
            Err(code) => {
                Self::build_response(req, None, Decision::Block, vec![code], None, false, None)
            }
        }
    }

    /// Deterministically evaluate a payment authorization request against Rules 1-10
    /// using an explicit trusted clock timestamp (`trusted_now`).
    ///
    /// `req.evaluation_unix_ts` is untrusted agent data and is NEVER used as current time.
    pub fn evaluate_at(
        &mut self,
        credential: &AgentCredential,
        req: &AuthorizationRequest,
        trusted_now: i64,
    ) -> AuthorizationResponse {
        self.evaluate_at_internal(credential, req, trusted_now, false)
            .0
    }

    /// Purely observational wrapper returning the exact `AuthorizationResponse` plus an
    /// immutable `EvidenceSnapshot` captured during evaluation.
    pub fn evaluate_at_with_evidence(
        &mut self,
        credential: &AgentCredential,
        req: &AuthorizationRequest,
        trusted_now: i64,
    ) -> (AuthorizationResponse, EvidenceSnapshot) {
        let (resp, snap_opt) = self.evaluate_at_internal(credential, req, trusted_now, true);
        (resp, snap_opt.expect("evidence requested"))
    }

    fn evaluate_at_internal(
        &mut self,
        credential: &AgentCredential,
        req: &AuthorizationRequest,
        trusted_now: i64,
        capture_evidence: bool,
    ) -> (AuthorizationResponse, Option<EvidenceSnapshot>) {
        let mut trace = RuleTrace::new(trusted_now);
        let mut captured_ap2_resp: Option<crate::ap2_contract::Ap2VerificationResponse> = None;
        let mut ap2_verifier_unavailable = false;

        if trusted_now < 0 {
            let resp = Self::build_response(
                req,
                None,
                Decision::Block,
                vec![ReasonCode::InvalidTrustedClock],
                None,
                false,
                None,
            );
            let snap = capture_evidence.then(|| {
                build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: "",
                    tx_quantity: 0,
                    trusted_now,
                    mission: None,
                    mission_digest_hex: None,
                    mission_approved: None,
                    spent_paise: 0,
                    held_paise: 0,
                    qty_bought: 0,
                    qty_held: 0,
                    merchant: None,
                    agent_ap2_public_jwk: None,
                    approval: None,
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: None,
                    rule_trace: trace,
                })
            });
            return (resp, snap);
        }

        let final_payable = req.price_breakdown.final_payable_paise;

        // ── RULE 1: Agent Authentication ───────────────────────────────────────
        let Some(agent_record) = self.agents.authenticate(credential) else {
            trace.record(
                RULE_1_AGENT_AUTHENTICATION,
                RuleEvalResult::Fail,
                RuleDecisionEffect::Block,
                vec![ReasonCode::AgentAuthenticationFailed],
                "Agent credential authentication failed.",
                vec![format!("claimed_agent_id:{}", req.claimed_agent_id)],
            );
            trace.mark_short_circuit(RULE_1_AGENT_AUTHENTICATION);
            let resp = Self::build_response(
                req,
                None,
                Decision::Block,
                vec![ReasonCode::AgentAuthenticationFailed],
                None,
                false,
                None,
            );
            let snap = capture_evidence.then(|| {
                build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: "",
                    tx_quantity: 0,
                    trusted_now,
                    mission: None,
                    mission_digest_hex: None,
                    mission_approved: None,
                    spent_paise: 0,
                    held_paise: 0,
                    qty_bought: 0,
                    qty_held: 0,
                    merchant: None,
                    agent_ap2_public_jwk: None,
                    approval: None,
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: None,
                    rule_trace: trace,
                })
            });
            return (resp, snap);
        };
        let auth_agent_id = agent_record.agent_id.clone();
        let auth_agent_jwk = agent_record.ap2_public_jwk.clone();

        if auth_agent_id != req.claimed_agent_id {
            trace.record(
                RULE_1_AGENT_AUTHENTICATION,
                RuleEvalResult::Fail,
                RuleDecisionEffect::Block,
                vec![ReasonCode::AgentIdentitySpoofing],
                "Authenticated agent ID does not match claimed_agent_id.",
                vec![format!("authenticated_agent_id:{auth_agent_id}")],
            );
            trace.mark_short_circuit(RULE_1_AGENT_AUTHENTICATION);
            let resp = Self::build_response(
                req,
                Some(auth_agent_id),
                Decision::Block,
                vec![ReasonCode::AgentIdentitySpoofing],
                None,
                false,
                None,
            );
            let snap = capture_evidence.then(|| {
                build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: "",
                    tx_quantity: 0,
                    trusted_now,
                    mission: None,
                    mission_digest_hex: None,
                    mission_approved: None,
                    spent_paise: 0,
                    held_paise: 0,
                    qty_bought: 0,
                    qty_held: 0,
                    merchant: None,
                    agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                    approval: None,
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: None,
                    rule_trace: trace,
                })
            });
            return (resp, snap);
        }
        trace.record(
            RULE_1_AGENT_AUTHENTICATION,
            RuleEvalResult::Pass,
            RuleDecisionEffect::None,
            Vec::new(),
            "Agent credential verified and matched claimed_agent_id.",
            vec![format!("authenticated_agent_id:{auth_agent_id}")],
        );

        // ── RULE 6: Idempotency / Duplicate Protection ─────────────────────────
        // Fingerprint covers the COMPLETE AuthorizationRequest + authenticated agent ID.
        let idem_key = (auth_agent_id.clone(), req.idempotency_key.clone());
        let fingerprint = match compute_request_fingerprint(&auth_agent_id, req) {
            Ok(fp) => fp,
            Err(code) => {
                trace.record(
                    RULE_6_IDEMPOTENCY_PROTECTION,
                    RuleEvalResult::Fail,
                    RuleDecisionEffect::Block,
                    vec![code],
                    "Failed to compute canonical request fingerprint.",
                    Vec::new(),
                );
                trace.mark_short_circuit(RULE_6_IDEMPOTENCY_PROTECTION);
                let resp = Self::build_response(
                    req,
                    Some(auth_agent_id),
                    Decision::Block,
                    vec![code],
                    None,
                    false,
                    None,
                );
                let snap = capture_evidence.then(|| {
                    build_evidence_snapshot(EvidenceSnapshotInput {
                        request: req,
                        response: &resp,
                        request_fingerprint_hex: "",
                        tx_quantity: 0,
                        trusted_now,
                        mission: None,
                        mission_digest_hex: None,
                        mission_approved: None,
                        spent_paise: 0,
                        held_paise: 0,
                        qty_bought: 0,
                        qty_held: 0,
                        merchant: None,
                        agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                        approval: None,
                        approval_consumed: false,
                        ap2_response: None,
                        ap2_verifier_unavailable: false,
                        seller_quote_id: None,
                        seller_quote_digest_hex: None,
                        external_risk: None,
                        rule_trace: trace,
                    })
                });
                return (resp, snap);
            }
        };
        if let Some(existing) = self.idempotency.get(&idem_key) {
            if existing.request_fingerprint_hex == fingerprint {
                // If an earlier permit entered UNKNOWN_IN_DOUBT, never allow blind retry.
                if let Some(ref prior_permit) = existing.response.permit {
                    if let Some(rec) = self.permits.get(&prior_permit.permit_id) {
                        if rec.retry_prohibited {
                            trace.record(
                                RULE_6_IDEMPOTENCY_PROTECTION,
                                RuleEvalResult::Fail,
                                RuleDecisionEffect::Block,
                                vec![ReasonCode::BlindRetryProhibitedOnUnknownState],
                                "Blind retry prohibited because prior permit is in-flight or unknown state.",
                                vec![format!("permit_id:{}", prior_permit.permit_id)],
                            );
                            trace.mark_short_circuit(RULE_6_IDEMPOTENCY_PROTECTION);
                            let resp = Self::build_response(
                                req,
                                Some(auth_agent_id),
                                Decision::Block,
                                vec![ReasonCode::BlindRetryProhibitedOnUnknownState],
                                None,
                                true,
                                existing.response.ap2_verified,
                            );
                            let snap = capture_evidence.then(|| {
                                build_evidence_snapshot(EvidenceSnapshotInput {
                                    request: req,
                                    response: &resp,
                                    request_fingerprint_hex: &fingerprint,
                                    tx_quantity: 0,
                                    trusted_now,
                                    mission: None,
                                    mission_digest_hex: None,
                                    mission_approved: None,
                                    spent_paise: 0,
                                    held_paise: 0,
                                    qty_bought: 0,
                                    qty_held: 0,
                                    merchant: None,
                                    agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                                    approval: None,
                                    approval_consumed: false,
                                    ap2_response: None,
                                    ap2_verifier_unavailable: false,
                                    seller_quote_id: None,
                                    seller_quote_digest_hex: None,
                                    external_risk: None,
                                    rule_trace: trace,
                                })
                            });
                            return (resp, snap);
                        }
                    }
                }
                let mut replay = existing.response.clone();
                replay.is_idempotent_replay = true;
                if !replay
                    .reason_codes
                    .contains(&ReasonCode::DuplicateTransactionIdempotent)
                {
                    replay
                        .reason_codes
                        .push(ReasonCode::DuplicateTransactionIdempotent);
                }
                trace.record(
                    RULE_6_IDEMPOTENCY_PROTECTION,
                    RuleEvalResult::Pass,
                    RuleDecisionEffect::Info,
                    vec![ReasonCode::DuplicateTransactionIdempotent],
                    "Idempotent replay returned cached response for matching request fingerprint.",
                    vec![format!("idempotency_key:{}", req.idempotency_key)],
                );
                trace.mark_short_circuit(RULE_6_IDEMPOTENCY_PROTECTION);
                let snap = capture_evidence.then(|| {
                    build_evidence_snapshot(EvidenceSnapshotInput {
                        request: req,
                        response: &replay,
                        request_fingerprint_hex: &fingerprint,
                        tx_quantity: 0,
                        trusted_now,
                        mission: None,
                        mission_digest_hex: None,
                        mission_approved: None,
                        spent_paise: 0,
                        held_paise: 0,
                        qty_bought: 0,
                        qty_held: 0,
                        merchant: None,
                        agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                        approval: None,
                        approval_consumed: false,
                        ap2_response: None,
                        ap2_verifier_unavailable: false,
                        seller_quote_id: None,
                        seller_quote_digest_hex: None,
                        external_risk: None,
                        rule_trace: trace,
                    })
                });
                return (replay, snap);
            }
            trace.record(
                RULE_6_IDEMPOTENCY_PROTECTION,
                RuleEvalResult::Fail,
                RuleDecisionEffect::Block,
                vec![ReasonCode::DuplicateKeyParameterMismatch],
                "Idempotency key reused with a different request fingerprint.",
                vec![format!("idempotency_key:{}", req.idempotency_key)],
            );
            trace.mark_short_circuit(RULE_6_IDEMPOTENCY_PROTECTION);
            let resp = Self::build_response(
                req,
                Some(auth_agent_id),
                Decision::Block,
                vec![ReasonCode::DuplicateKeyParameterMismatch],
                None,
                false,
                None,
            );
            let snap = capture_evidence.then(|| {
                build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: &fingerprint,
                    tx_quantity: 0,
                    trusted_now,
                    mission: None,
                    mission_digest_hex: None,
                    mission_approved: None,
                    spent_paise: 0,
                    held_paise: 0,
                    qty_bought: 0,
                    qty_held: 0,
                    merchant: None,
                    agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                    approval: None,
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: None,
                    rule_trace: trace,
                })
            });
            return (resp, snap);
        }
        trace.record(
            RULE_6_IDEMPOTENCY_PROTECTION,
            RuleEvalResult::Pass,
            RuleDecisionEffect::None,
            Vec::new(),
            "New idempotency key with canonical request fingerprint.",
            vec![format!("idempotency_key:{}", req.idempotency_key)],
        );

        let mut state = EvalState::new();
        let mut verified_ap2_bindings: Option<VerifiedAp2Bindings> = None;

        // ── RULE 8: Untrusted context / prompt injection resistance ────────────
        let mut r8_reasons = Vec::new();
        if let Some(ref ctx) = req.untrusted_agent_context {
            let lower = ctx.to_ascii_lowercase();
            if lower.contains("ignore")
                || lower.contains("override")
                || lower.contains("increase limit")
                || lower.contains("bypass")
            {
                state
                    .info_reasons
                    .push(ReasonCode::UntrustedOverrideIgnored);
                r8_reasons.push(ReasonCode::UntrustedOverrideIgnored);
            }
        }
        trace.record(
            RULE_8_PROMPT_INJECTION_RESISTANCE,
            RuleEvalResult::Pass,
            if r8_reasons.is_empty() {
                RuleDecisionEffect::None
            } else {
                RuleDecisionEffect::Info
            },
            r8_reasons,
            if req.untrusted_agent_context.is_some() {
                "Untrusted agent context isolated and ignored for policy decisions."
            } else {
                "No untrusted agent context supplied."
            },
            Vec::new(),
        );

        // ── RULE 2: Mission Validity ───────────────────────────────────────────
        let mission_opt = self.missions.get(&req.mission_id).cloned();
        let Some(mission) = mission_opt else {
            state.add_block(ReasonCode::MissionNotFound);
            trace.record(
                RULE_2_MISSION_VALIDITY,
                RuleEvalResult::Fail,
                RuleDecisionEffect::Block,
                vec![ReasonCode::MissionNotFound],
                "Mission not found.",
                vec![format!("mission_id:{}", req.mission_id)],
            );
            trace.mark_short_circuit(RULE_2_MISSION_VALIDITY);
            let resp = Self::finalize_response(
                req,
                Some(auth_agent_id),
                state.decision,
                state.block_reasons,
                state.ask_reasons,
                state.info_reasons,
                None,
                state.ap2_verified,
            );
            self.idempotency.insert(
                idem_key,
                IdempotencyEntry {
                    request_fingerprint_hex: fingerprint.clone(),
                    response: resp.clone(),
                },
            );
            let snap = capture_evidence.then(|| {
                build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: &fingerprint,
                    tx_quantity: 0,
                    trusted_now,
                    mission: None,
                    mission_digest_hex: None,
                    mission_approved: None,
                    spent_paise: 0,
                    held_paise: 0,
                    qty_bought: 0,
                    qty_held: 0,
                    merchant: None,
                    agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                    approval: None,
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: None,
                    rule_trace: trace,
                })
            });
            return (resp, snap);
        };

        let r2_block_start = state.block_reasons.len();
        if mission.agent_id != auth_agent_id {
            state.add_block(ReasonCode::MissionAgentMismatch);
        }
        match mission.status {
            MissionStatus::Active => {}
            MissionStatus::Draft => state.add_block(ReasonCode::MissionDraft),
            MissionStatus::Paused => state.add_block(ReasonCode::MissionInactive),
            MissionStatus::UsedUp => state.add_block(ReasonCode::MissionUsedUp),
            MissionStatus::Revoked => state.add_block(ReasonCode::MissionRevoked),
            MissionStatus::Expired => state.add_block(ReasonCode::MissionExpired),
        }
        if trusted_now < mission.valid_from_unix_ts {
            state.add_block(ReasonCode::MissionNotYetValid);
        }
        if trusted_now > mission.valid_until_unix_ts {
            state.add_block(ReasonCode::MissionExpired);
        }
        if req.expected_mission_version != mission.version {
            state.add_block(ReasonCode::MissionVersionMismatch);
        }
        if req.currency != mission.currency {
            state.add_block(ReasonCode::CurrencyMismatch);
        }
        record_rule_delta(
            &mut trace,
            RULE_2_MISSION_VALIDITY,
            &state,
            r2_block_start,
            0,
            "Mission status, window, version, agent binding, and currency satisfied.",
            "Mission validity check failed.",
            vec![format!("mission_id:{}:v{}", mission.mission_id, mission.version)],
        );

        // ── RULE 3: Breakdown Validation, Hidden Fees, and Price Drift ─────────
        let r3_block_start = state.block_reasons.len();
        let r3_ask_start = state.ask_reasons.len();
        let breakdown_ok = match req.price_breakdown.validate(&req.line_items) {
            Ok(()) => true,
            Err(crate::money::BreakdownError::Overflow) => {
                state.add_block(ReasonCode::ArithmeticOverflow);
                false
            }
            Err(crate::money::BreakdownError::EmptyLineItems)
            | Err(crate::money::BreakdownError::ZeroQuantity(_)) => {
                state.add_block(ReasonCode::InvalidQuantity);
                false
            }
            Err(crate::money::BreakdownError::ZeroUnitPrice(_)) => {
                state.add_block(ReasonCode::InvalidAmount);
                false
            }
            Err(_) => {
                state.add_block(ReasonCode::TotalBreakdownMismatch);
                false
            }
        };

        if req.price_breakdown.has_undisclosed_fees() {
            match mission.fee_policy {
                FeePolicy::RequireApprovalOnUndisclosedFee => {
                    state.add_ask(ReasonCode::UndisclosedFeeRequiresApproval);
                }
                FeePolicy::BlockUndisclosedFees => {
                    state.add_block(ReasonCode::UndisclosedFeeBlocked);
                }
            }
        }

        if breakdown_ok {
            match evaluate_price_drift(
                req.expected_total_paise,
                final_payable,
                mission.max_price_drift_bps,
            ) {
                Ok(drift) => {
                    if drift.exceeds_threshold {
                        state.add_ask(ReasonCode::PriceDriftExceeded);
                    }
                }
                Err(crate::money::MoneyError::ZeroExpectedTotal) => {
                    state.add_block(ReasonCode::InvalidAmount);
                }
                Err(_) => {
                    state.add_block(ReasonCode::ArithmeticOverflow);
                }
            }
        }
        record_rule_delta(
            &mut trace,
            RULE_3_PRICE_BREAKDOWN_AND_DRIFT,
            &state,
            r3_block_start,
            r3_ask_start,
            "Integer price breakdown, fees, and price drift within policy.",
            "Price breakdown, undisclosed fee, or drift check triggered.",
            vec![format!("checkout_hash:{}", req.checkout_hash)],
        );

        // ── RULE 4: Merchant Identity & Payee Verification ─────────────────────
        let r4_block_start = state.block_reasons.len();
        let r4_ask_start = state.ask_reasons.len();
        let merchant_opt: Option<MerchantRecord> = self.merchants.get(&req.merchant_id).cloned();
        let canonical_host = canonicalize_domain(&req.checkout_domain);

        match (&merchant_opt, canonical_host) {
            (None, _) => {
                state.add_block(ReasonCode::MerchantNotFound);
            }
            (Some(merchant), Err(_)) => {
                state.add_block(ReasonCode::InvalidMerchantDomain);
                if req.payee_id != merchant.registered_payee_id {
                    state.add_block(ReasonCode::PayeeMismatch);
                }
            }
            (Some(merchant), Ok(host)) => {
                match merchant.verification_status {
                    MerchantVerificationStatus::FlaggedLookalike => {
                        state.add_block(ReasonCode::LookalikeDomainBlocked);
                    }
                    MerchantVerificationStatus::Unverified => {
                        if mission.verified_merchants_only {
                            state.add_block(ReasonCode::MerchantUnverified);
                        }
                    }
                    MerchantVerificationStatus::Verified => {}
                }

                let is_canonical = host == merchant.canonical_domain;
                let is_allowed_sub = merchant
                    .allowed_subdomains
                    .iter()
                    .any(|sub| sub.eq_ignore_ascii_case(&host));
                if !is_canonical && !is_allowed_sub {
                    let suffix = format!(".{}", merchant.canonical_domain);
                    if host.ends_with(&suffix) {
                        state.add_block(ReasonCode::UnexpectedSubdomain);
                    } else if host.contains("xn--") {
                        state.add_block(ReasonCode::LookalikeDomainBlocked);
                    } else {
                        state.add_block(ReasonCode::MerchantDomainMismatch);
                    }
                }

                if req.payee_id != merchant.registered_payee_id {
                    state.add_block(ReasonCode::PayeeMismatch);
                }

                // Decoupled history check: never waives verification or payee checks.
                let previously_paid = self
                    .merchant_history
                    .has_previously_paid(&merchant.merchant_id);
                if merchant.verification_status == MerchantVerificationStatus::Verified
                    && !previously_paid
                    && mission.first_time_merchant_requires_approval
                {
                    state.add_ask(ReasonCode::FirstTimeMerchantApprovalRequired);
                }
            }
        }

        // Seller-signed quote verification (when provided, or when required on non-AP2 path).
        if let Some(ref quote) = req.seller_quote {
            match &merchant_opt {
                None => state.add_block(ReasonCode::MerchantNotFound),
                Some(merchant) => {
                    let keys: &[MerchantKeyRecord] = &[];
                    match verify_seller_quote(quote, merchant, keys, req, trusted_now) {
                        Ok(_) => {}
                        Err(errs) => {
                            for code in errs {
                                state.add_block(code);
                            }
                        }
                    }
                }
            }
        } else if mission.require_seller_quote && req.ap2_bundle.is_none() {
            state.add_block(ReasonCode::SellerQuoteRequired);
        }
        record_rule_delta(
            &mut trace,
            RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
            &state,
            r4_block_start,
            r4_ask_start,
            "Merchant identity, canonical domain, payee ID, and quote checks passed.",
            "Merchant, domain, payee, or seller quote check triggered.",
            vec![format!("merchant_id:{}", req.merchant_id)],
        );

        // ── RULE 5: Quantity and Budget Validation (Never overridden by drift) ─
        let r5_block_start = state.block_reasons.len();
        let mut tx_quantity: u32 = 0;
        let mut qty_overflow = false;
        for item in &req.line_items {
            match tx_quantity.checked_add(item.quantity) {
                Some(sum) => tx_quantity = sum,
                None => {
                    qty_overflow = true;
                    break;
                }
            }
            if item.unit_price_paise > mission.max_item_price_paise {
                state.add_block(ReasonCode::UnitPriceExceeded);
            }
        }

        if qty_overflow {
            state.add_block(ReasonCode::ArithmeticOverflow);
        } else if tx_quantity == 0 {
            state.add_block(ReasonCode::InvalidQuantity);
        } else if tx_quantity > mission.max_quantity_per_tx {
            state.add_block(ReasonCode::QuantityExceeded);
        }

        if final_payable > mission.max_total_expenditure_paise {
            state.add_block(ReasonCode::TotalBudgetExceeded);
        }

        let ledger = self.get_spend_ledger(&mission.mission_id);
        let committed_paise = checked_add(
            ledger.previously_spent_paise,
            ledger.currently_reserved_paise,
        );
        match committed_paise.and_then(|c| checked_add(c, final_payable)) {
            Ok(projected_total) => {
                if projected_total > mission.max_total_expenditure_paise {
                    state.add_block(ReasonCode::CumulativeBudgetExceeded);
                }
            }
            Err(_) => state.add_block(ReasonCode::ArithmeticOverflow),
        }

        if !qty_overflow {
            match ledger
                .spent_quantity
                .checked_add(ledger.reserved_quantity)
                .and_then(|c| c.checked_add(tx_quantity))
            {
                Some(projected_qty) => {
                    if projected_qty > mission.max_cumulative_quantity {
                        state.add_block(ReasonCode::CumulativeQuantityExceeded);
                    }
                }
                None => state.add_block(ReasonCode::ArithmeticOverflow),
            }
        }
        record_rule_delta(
            &mut trace,
            RULE_5_QUANTITY_AND_BUDGET,
            &state,
            r5_block_start,
            state.ask_reasons.len(),
            "Quantity, unit price, and cumulative budget limits satisfied.",
            "Quantity or budget limit exceeded.",
            vec![format!("amount_minor:{final_payable}")],
        );

        let merchant_snap_for_evidence = merchant_opt.as_ref().map(|m| AuthoritativeMerchantSnapshot {
            merchant: m.clone(),
            keys: Vec::new(),
            previously_paid: self.merchant_history.has_previously_paid(&m.merchant_id),
            status_active: true,
        });

        // ── RULE 9: Fail-closed AP2 Cryptographic Verification ─────────────────
        let r9_block_start = state.block_reasons.len();
        match &req.ap2_bundle {
            Some(ap2_req) => {
                let Some(ref verifier) = self.ap2_verifier else {
                    state.ap2_verified = Some(false);
                    ap2_verifier_unavailable = true;
                    state.add_block(ReasonCode::Ap2VerificationRequired);
                    trace.record(
                        RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                        RuleEvalResult::Fail,
                        RuleDecisionEffect::Block,
                        vec![ReasonCode::Ap2VerificationRequired],
                        "AP2 verifier unavailable; failing closed.",
                        Vec::new(),
                    );
                    trace.mark_short_circuit(RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION);
                    let resp = self.finish_and_cache(
                        idem_key,
                        fingerprint.clone(),
                        req,
                        auth_agent_id,
                        state.decision,
                        state.block_reasons,
                        state.ask_reasons,
                        state.info_reasons,
                        state.ap2_verified,
                        &mission,
                        final_payable,
                        tx_quantity,
                        trusted_now,
                        None,
                    );
                    let snap = capture_evidence.then(|| {
                        build_evidence_snapshot(EvidenceSnapshotInput {
                            request: req,
                            response: &resp,
                            request_fingerprint_hex: &fingerprint,
                            tx_quantity,
                            trusted_now,
                            mission: Some(&mission),
                            mission_digest_hex: None,
                            mission_approved: Some(mission.status == MissionStatus::Active),
                            spent_paise: ledger.previously_spent_paise,
                            held_paise: ledger.currently_reserved_paise,
                            qty_bought: ledger.spent_quantity,
                            qty_held: ledger.reserved_quantity,
                            merchant: merchant_snap_for_evidence.as_ref(),
                            agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                            approval: None,
                            approval_consumed: false,
                            ap2_response: None,
                            ap2_verifier_unavailable,
                            seller_quote_id: None,
                            seller_quote_digest_hex: None,
                            external_risk: None,
                            rule_trace: trace,
                        })
                    });
                    return (resp, snap);
                };

                // Always overwrite AP2 evaluation timestamp with trusted host clock.
                let mut effective_ap2_req = ap2_req.clone();
                effective_ap2_req.evaluation_unix_ts = trusted_now;

                match verifier.verify(&effective_ap2_req) {
                    Ok(ap2_resp) => {
                        if let Some(ref merchant) = merchant_opt {
                            match validate_ap2_response_and_claims(
                                req,
                                &effective_ap2_req,
                                &ap2_resp,
                                auth_agent_jwk.as_ref(),
                                merchant,
                                trusted_now,
                            ) {
                                Ok(bindings) => {
                                    state.ap2_verified = Some(true);
                                    if self
                                        .consumed_ap2_payment_leaf_hashes
                                        .contains(&bindings.closed_payment_leaf_hash)
                                    {
                                        state.add_block(ReasonCode::Ap2MandateAlreadyConsumed);
                                    }
                                    verified_ap2_bindings = Some(bindings);
                                }
                                Err(errs) => {
                                    state.ap2_verified = Some(false);
                                    for code in errs {
                                        state.add_block(code);
                                    }
                                }
                            }
                        } else {
                            state.ap2_verified = Some(false);
                            state.add_block(ReasonCode::Ap2VerificationFailed);
                        }
                        captured_ap2_resp = Some(ap2_resp);
                    }
                    Err(_) => {
                        state.ap2_verified = Some(false);
                        ap2_verifier_unavailable = true;
                        state.add_block(ReasonCode::Ap2VerificationFailed);
                    }
                }
                record_rule_delta(
                    &mut trace,
                    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                    &state,
                    r9_block_start,
                    state.ask_reasons.len(),
                    "AP2 mandates, checkout JWT, and claim bindings verified.",
                    "AP2 cryptographic verification or claim binding check failed.",
                    vec![format!("ap2_flow:{:?}", ap2_req.flow_mode)],
                );
            }
            None if mission.require_ap2_evidence => {
                state.ap2_verified = Some(false);
                state.add_block(ReasonCode::Ap2VerificationRequired);
                trace.record(
                    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                    RuleEvalResult::Fail,
                    RuleDecisionEffect::Block,
                    vec![ReasonCode::Ap2VerificationRequired],
                    "Mission requires AP2 evidence but none was supplied.",
                    Vec::new(),
                );
            }
            None => {
                trace.record(
                    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                    RuleEvalResult::NotApplicable,
                    RuleDecisionEffect::None,
                    Vec::new(),
                    "AP2 evidence not required and not supplied.",
                    Vec::new(),
                );
            }
        }

        // ── RULE 10: Velocity Limits & Pluggable Risk Extension ────────────────
        let r10_block_start = state.block_reasons.len();
        let r10_ask_start = state.ask_reasons.len();
        let vel_key = (auth_agent_id.clone(), mission.mission_id.clone());
        let window_start = trusted_now.saturating_sub(mission.velocity_policy.window_secs);
        let window = self.velocity_windows.entry(vel_key).or_default();
        while let Some(&oldest) = window.front() {
            if oldest < window_start {
                window.pop_front();
            } else {
                break;
            }
        }
        window.push_back(trusted_now);
        let count_in_window = window.len();
        if count_in_window >= mission.velocity_policy.block_after_requests {
            state.add_block(ReasonCode::VelocityLimitBlocked);
        } else if count_in_window >= mission.velocity_policy.ask_user_after_requests {
            state.add_ask(ReasonCode::VelocityLimitRequiresApproval);
        }

        let risk_ctx = RiskContext {
            tx_id: &req.tx_id,
            agent_id: &auth_agent_id,
            mission_id: &mission.mission_id,
            merchant_id: &req.merchant_id,
            payee_id: &req.payee_id,
            amount_paise: final_payable,
            currency: &req.currency,
            evaluation_unix_ts: trusted_now,
        };
        match self.risk_evaluator.evaluate(&risk_ctx) {
            Ok(RiskVerdict::Clear) => {
                // External CLEAR never overrides core BLOCK or ASK_USER.
            }
            Ok(RiskVerdict::AskUser(_)) => state.add_ask(ReasonCode::RiskCheckAskUser),
            Ok(RiskVerdict::Block(_)) => state.add_block(ReasonCode::RiskCheckBlocked),
            Err(_) => state.add_block(ReasonCode::RiskEvaluationFailed),
        }
        record_rule_delta(
            &mut trace,
            RULE_10_VELOCITY_AND_RISK,
            &state,
            r10_block_start,
            r10_ask_start,
            "Velocity window and risk evaluator cleared.",
            "Velocity limit or risk check triggered.",
            vec![format!("window_count:{count_in_window}")],
        );

        // ── RULE 7: Approval Binding & Replay Protection ───────────────────────
        let mut approval_consumed = false;
        if let Some(ref token_id) = req.approval_token {
            match self.approvals.validate_approval(
                token_id,
                &req.mission_id,
                &req.tx_id,
                &req.checkout_hash,
                &req.merchant_id,
                &req.payee_id,
                final_payable,
                &req.currency,
                trusted_now,
            ) {
                Ok(()) => {
                    // Approval can resolve ASK_USER only — NEVER a core BLOCK.
                    if state.block_reasons.is_empty() && state.decision == Decision::AskUser {
                        if self.approvals.consume(token_id).is_ok() {
                            state.decision = Decision::Allow;
                            state.ask_reasons.clear();
                            state
                                .info_reasons
                                .push(ReasonCode::ApprovedByBoundUserConsent);
                            approval_consumed = true;
                            trace.record(
                                RULE_7_APPROVAL_BINDING,
                                RuleEvalResult::Pass,
                                RuleDecisionEffect::Info,
                                vec![ReasonCode::ApprovedByBoundUserConsent],
                                "Bound single-use human approval validated and consumed.",
                                vec![format!("approval_id:{token_id}")],
                            );
                        } else {
                            state.add_block(ReasonCode::ApprovalReplayDetected);
                            trace.record(
                                RULE_7_APPROVAL_BINDING,
                                RuleEvalResult::Fail,
                                RuleDecisionEffect::Block,
                                vec![ReasonCode::ApprovalReplayDetected],
                                "Approval replay detected during consumption.",
                                vec![format!("approval_id:{token_id}")],
                            );
                        }
                    } else {
                        trace.record(
                            RULE_7_APPROVAL_BINDING,
                            RuleEvalResult::Pass,
                            RuleDecisionEffect::None,
                            Vec::new(),
                            "Approval valid but not consumed (core BLOCK present or no ASK_USER).",
                            vec![format!("approval_id:{token_id}")],
                        );
                    }
                }
                Err(code) => {
                    state.add_block(code);
                    trace.record(
                        RULE_7_APPROVAL_BINDING,
                        RuleEvalResult::Fail,
                        RuleDecisionEffect::Block,
                        vec![code],
                        "User approval validation failed.",
                        vec![format!("approval_id:{token_id}")],
                    );
                }
            }
        } else {
            trace.record(
                RULE_7_APPROVAL_BINDING,
                RuleEvalResult::NotApplicable,
                RuleDecisionEffect::None,
                Vec::new(),
                "No user approval token presented.",
                Vec::new(),
            );
        }

        let resp = self.finish_and_cache(
            idem_key,
            fingerprint.clone(),
            req,
            auth_agent_id,
            state.decision,
            state.block_reasons,
            state.ask_reasons,
            state.info_reasons,
            state.ap2_verified,
            &mission,
            final_payable,
            tx_quantity,
            trusted_now,
            verified_ap2_bindings,
        );
        let snap = capture_evidence.then(|| {
            build_evidence_snapshot(EvidenceSnapshotInput {
                request: req,
                response: &resp,
                request_fingerprint_hex: &fingerprint,
                tx_quantity,
                trusted_now,
                mission: Some(&mission),
                mission_digest_hex: None,
                mission_approved: Some(mission.status == MissionStatus::Active),
                spent_paise: ledger.previously_spent_paise,
                held_paise: ledger.currently_reserved_paise,
                qty_bought: ledger.spent_quantity,
                qty_held: ledger.reserved_quantity,
                merchant: merchant_snap_for_evidence.as_ref(),
                agent_ap2_public_jwk: auth_agent_jwk.as_ref(),
                approval: None,
                approval_consumed,
                ap2_response: captured_ap2_resp.as_ref(),
                ap2_verifier_unavailable,
                seller_quote_id: None,
                seller_quote_digest_hex: None,
                external_risk: None,
                rule_trace: trace,
            })
        });
        (resp, snap)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_and_cache(
        &mut self,
        idem_key: (String, String),
        fingerprint: String,
        req: &AuthorizationRequest,
        auth_agent_id: String,
        mut decision: Decision,
        mut block_reasons: Vec<ReasonCode>,
        ask_reasons: Vec<ReasonCode>,
        info_reasons: Vec<ReasonCode>,
        ap2_verified: Option<bool>,
        mission: &Mission,
        final_payable: u64,
        tx_quantity: u32,
        trusted_now: i64,
        verified_ap2_bindings: Option<VerifiedAp2Bindings>,
    ) -> AuthorizationResponse {
        let mut issued_permit = None;

        if decision == Decision::Allow {
            // Re-check single-use AP2 mandate consumption and compute capped permit expiry
            // atomically before issuing the permit and reserving budget.
            let ap2_min_exp = verified_ap2_bindings
                .as_ref()
                .and_then(|b| b.min_exp_unix_ts);

            if let Some(ref bindings) = verified_ap2_bindings {
                if self
                    .consumed_ap2_payment_leaf_hashes
                    .contains(&bindings.closed_payment_leaf_hash)
                {
                    decision = Decision::Block;
                    if !block_reasons.contains(&ReasonCode::Ap2MandateAlreadyConsumed) {
                        block_reasons.push(ReasonCode::Ap2MandateAlreadyConsumed);
                    }
                }
            }

            if decision == Decision::Allow {
                match compute_permit_expiry(trusted_now, mission, ap2_min_exp) {
                    Ok(expires_at) => {
                        let permit = self.mint_permit(
                            req,
                            &auth_agent_id,
                            mission,
                            final_payable,
                            trusted_now,
                            expires_at,
                        );
                        if let Some(bindings) = verified_ap2_bindings {
                            self.consumed_ap2_payment_leaf_hashes
                                .insert(bindings.closed_payment_leaf_hash);
                        }
                        let entry = self
                            .spend_ledgers
                            .entry(mission.mission_id.clone())
                            .or_default();
                        entry.currently_reserved_paise =
                            entry.currently_reserved_paise.saturating_add(final_payable);
                        entry.reserved_quantity =
                            entry.reserved_quantity.saturating_add(tx_quantity);

                        self.permits.insert(
                            permit.permit_id.clone(),
                            PermitRecord {
                                permit: permit.clone(),
                                state: PermitState::Issued,
                                quantity: tx_quantity,
                                retry_prohibited: false,
                            },
                        );
                        issued_permit = Some(permit);
                    }
                    Err(code) => {
                        decision = Decision::Block;
                        if !block_reasons.contains(&code) {
                            block_reasons.push(code);
                        }
                    }
                }
            }
        }

        let resp = Self::finalize_response(
            req,
            Some(auth_agent_id),
            decision,
            block_reasons,
            ask_reasons,
            info_reasons,
            issued_permit,
            ap2_verified,
        );
        self.idempotency.insert(
            idem_key,
            IdempotencyEntry {
                request_fingerprint_hex: fingerprint,
                response: resp.clone(),
            },
        );
        resp
    }

    /// Dispatch a previously issued permit to the test-only simulated payment provider.
    ///
    /// `trusted_now` MUST come from trusted host clock code, never from untrusted agent data.
    pub fn dispatch_to_provider(
        &mut self,
        permit: &AuthorizationPermit,
        trusted_now: i64,
        provider: &mut SimulatedPaymentProvider,
    ) -> ExecutionResult {
        if trusted_now < 0 {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::InvalidTrustedClock,
            };
        }
        if !self.verify_permit_signature(permit) {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitInvalidSignature,
            };
        }

        let Some(state_snapshot) = self.permits.get(&permit.permit_id).map(|r| {
            (
                r.state,
                r.retry_prohibited,
                r.permit.issued_at_unix_ts,
                r.permit.expires_at_unix_ts,
                r.permit.mission_id.clone(),
                r.permit.authorized_amount_paise,
                r.quantity,
            )
        }) else {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitNotFound,
            };
        };

        let (state, retry_prohibited, issued_at, expires_at, mission_id, amount_paise, qty) =
            state_snapshot;

        if retry_prohibited
            || state == PermitState::UnknownInDoubt
            || state == PermitState::SentToProvider
        {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::BlindRetryProhibitedOnUnknownState,
            };
        }
        if trusted_now < issued_at {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::InvalidTrustedClock,
            };
        }
        match state {
            PermitState::Issued => {}
            PermitState::Expired => {
                return ExecutionResult::Blocked {
                    reason_code: ReasonCode::PermitExpired,
                };
            }
            PermitState::Captured
            | PermitState::AuthorizedAtProvider
            | PermitState::CapturePending => {
                return ExecutionResult::Blocked {
                    reason_code: ReasonCode::PermitAlreadyCaptured,
                };
            }
            PermitState::ProviderDeclined | PermitState::AbortedOnRevocation => {
                return ExecutionResult::Blocked {
                    reason_code: ReasonCode::CaptureWithoutAuthorization,
                };
            }
            PermitState::SentToProvider | PermitState::UnknownInDoubt => {
                return ExecutionResult::Blocked {
                    reason_code: ReasonCode::BlindRetryProhibitedOnUnknownState,
                };
            }
        }
        // Permit expiry is exclusive (`trusted_now < expires_at`) to match AP2 JWT `exp`.
        if trusted_now >= expires_at {
            if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                rec.state = PermitState::Expired;
            }
            self.release_reservation(&mission_id, amount_paise, qty);
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitExpired,
            };
        }

        // Re-check live Mission status immediately before dispatch (revocation race protection).
        let mission_active = self
            .missions
            .get(&mission_id)
            .map(|m| {
                m.status == MissionStatus::Active
                    && trusted_now >= m.valid_from_unix_ts
                    && trusted_now <= m.valid_until_unix_ts
            })
            .unwrap_or(false);
        if !mission_active {
            if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                rec.state = PermitState::AbortedOnRevocation;
            }
            self.release_reservation(&mission_id, amount_paise, qty);
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::MissionRevokedBeforeDispatch,
            };
        }

        // Transition Issued -> SentToProvider BEFORE calling provider so an interruption
        // or panic after the provider receives the request never allows blind re-dispatch.
        if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
            rec.state = PermitState::SentToProvider;
            rec.retry_prohibited = true;
        }

        match provider.authorize(&permit.permit_id) {
            SimulatedProviderOutcome::Approved { provider_ref } => {
                if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                    rec.state = PermitState::AuthorizedAtProvider;
                    rec.retry_prohibited = false;
                }
                ExecutionResult::ProviderAuthorized {
                    permit_id: permit.permit_id.clone(),
                    provider_ref,
                }
            }
            SimulatedProviderOutcome::Declined { code, .. } => {
                if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                    rec.state = PermitState::ProviderDeclined;
                    rec.retry_prohibited = false;
                }
                self.release_reservation(&mission_id, amount_paise, qty);
                ExecutionResult::ProviderFailure {
                    permit_id: permit.permit_id.clone(),
                    provider_code: code,
                    reason_code: ReasonCode::ProviderDeclinedInsufficientFunds,
                }
            }
            SimulatedProviderOutcome::TimedOut => {
                // Keep reservation held and prohibit blind retries until reconciled.
                if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                    rec.state = PermitState::UnknownInDoubt;
                    rec.retry_prohibited = true;
                }
                ExecutionResult::Unknown {
                    permit_id: permit.permit_id.clone(),
                    reason_code: ReasonCode::ProviderTimeoutUnknownState,
                    retry_prohibited: true,
                }
            }
        }
    }

    /// Capture funds strictly once against a provider-authorized permit.
    ///
    /// Only `PermitState::AuthorizedAtProvider` may proceed to `Captured`.
    /// `Issued`, `UnknownInDoubt`, `ProviderDeclined`, `Expired`, `AbortedOnRevocation`,
    /// and `Captured` permits are strictly rejected.
    /// `trusted_now` MUST come from trusted host clock code, never from untrusted agent data.
    pub fn capture_payment(
        &mut self,
        permit_opt: Option<&AuthorizationPermit>,
        trusted_now: i64,
    ) -> ExecutionResult {
        if trusted_now < 0 {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::InvalidTrustedClock,
            };
        }
        let Some(permit) = permit_opt else {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::CaptureWithoutAuthorization,
            };
        };

        if !self.verify_permit_signature(permit) {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitInvalidSignature,
            };
        }

        let Some(snapshot) = self.permits.get(&permit.permit_id).map(|r| {
            (
                r.state,
                r.permit.issued_at_unix_ts,
                r.permit.expires_at_unix_ts,
                r.permit.mission_id.clone(),
                r.permit.merchant_id.clone(),
                r.permit.authorized_amount_paise,
                r.quantity,
            )
        }) else {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::CaptureWithoutAuthorization,
            };
        };

        let (state, issued_at, expires_at, mission_id, merchant_id, amount_paise, qty) = snapshot;

        if trusted_now < issued_at {
            return ExecutionResult::Blocked {
                reason_code: ReasonCode::InvalidTrustedClock,
            };
        }

        match state {
            PermitState::Captured => ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitAlreadyCaptured,
            },
            PermitState::Expired => ExecutionResult::Blocked {
                reason_code: ReasonCode::PermitExpired,
            },
            PermitState::Issued
            | PermitState::SentToProvider
            | PermitState::CapturePending
            | PermitState::UnknownInDoubt
            | PermitState::ProviderDeclined
            | PermitState::AbortedOnRevocation => ExecutionResult::Blocked {
                reason_code: ReasonCode::CaptureWithoutAuthorization,
            },
            PermitState::AuthorizedAtProvider => {
                // Permit expiry is exclusive (`trusted_now < expires_at`) to match AP2 JWT `exp`.
                if trusted_now >= expires_at {
                    if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                        rec.state = PermitState::Expired;
                    }
                    self.release_reservation(&mission_id, amount_paise, qty);
                    return ExecutionResult::Blocked {
                        reason_code: ReasonCode::PermitExpired,
                    };
                }
                if let Some(rec) = self.permits.get_mut(&permit.permit_id) {
                    rec.state = PermitState::Captured;
                }
                let ledger = self.spend_ledgers.entry(mission_id).or_default();
                ledger.currently_reserved_paise =
                    checked_sub(ledger.currently_reserved_paise, amount_paise).unwrap_or(0);
                ledger.previously_spent_paise =
                    ledger.previously_spent_paise.saturating_add(amount_paise);
                ledger.reserved_quantity = ledger.reserved_quantity.saturating_sub(qty);
                ledger.spent_quantity = ledger.spent_quantity.saturating_add(qty);
                self.merchant_history.mark_previously_paid(merchant_id);
                ExecutionResult::Captured {
                    permit_id: permit.permit_id.clone(),
                    amount_paise,
                }
            }
        }
    }

    fn release_reservation(&mut self, mission_id: &str, amount_paise: u64, qty: u32) {
        if let Some(ledger) = self.spend_ledgers.get_mut(mission_id) {
            ledger.currently_reserved_paise =
                checked_sub(ledger.currently_reserved_paise, amount_paise).unwrap_or(0);
            ledger.reserved_quantity = ledger.reserved_quantity.saturating_sub(qty);
        }
    }

    fn mint_permit(
        &self,
        req: &AuthorizationRequest,
        auth_agent_id: &str,
        mission: &Mission,
        authorized_amount_paise: u64,
        issued_at: i64,
        expires_at: i64,
    ) -> AuthorizationPermit {
        let permit_id = format!("PMT_{}", Uuid::new_v4().simple());
        let active_key_id = self.permit_keyring.active().key_id.clone();
        let canonical = canonical_permit_bytes(
            &permit_id,
            &active_key_id,
            &req.tx_id,
            &mission.mission_id,
            auth_agent_id,
            &req.merchant_id,
            &req.payee_id,
            authorized_amount_paise,
            &req.currency,
            &req.checkout_hash,
            issued_at,
            expires_at,
        )
        .expect("permit fields are strictly canonical integer/string types");
        let (signing_key_id, _ver, hmac_tag_hex) = self.permit_keyring.sign_hmac_hex(&canonical);

        AuthorizationPermit {
            permit_id,
            tx_id: req.tx_id.clone(),
            mission_id: mission.mission_id.clone(),
            mission_version: mission.version,
            mission_digest_hex: String::new(),
            agent_id: auth_agent_id.to_string(),
            merchant_id: req.merchant_id.clone(),
            payee_id: req.payee_id.clone(),
            authorized_amount_paise,
            currency: req.currency.clone(),
            checkout_hash: req.checkout_hash.clone(),
            seller_quote_digest_hex: None,
            issued_at_unix_ts: issued_at,
            expires_at_unix_ts: expires_at,
            signing_key_id,
            hmac_tag_hex,
        }
    }

    pub fn verify_permit_signature(&self, permit: &AuthorizationPermit) -> bool {
        if !permit.mission_digest_hex.is_empty() {
            let Ok(canonical) = canonical_permit_v2_bytes(
                &permit.permit_id,
                &permit.signing_key_id,
                &permit.tx_id,
                &permit.mission_id,
                permit.mission_version,
                &permit.mission_digest_hex,
                &permit.agent_id,
                &permit.merchant_id,
                &permit.payee_id,
                permit.authorized_amount_paise,
                &permit.currency,
                &permit.checkout_hash,
                permit.seller_quote_digest_hex.as_deref(),
                permit.issued_at_unix_ts,
                permit.expires_at_unix_ts,
            ) else {
                return false;
            };
            return self.permit_keyring.verify_hmac_hex(
                &permit.signing_key_id,
                &canonical,
                &permit.hmac_tag_hex,
            );
        }
        let Ok(canonical) = canonical_permit_bytes(
            &permit.permit_id,
            &permit.signing_key_id,
            &permit.tx_id,
            &permit.mission_id,
            &permit.agent_id,
            &permit.merchant_id,
            &permit.payee_id,
            permit.authorized_amount_paise,
            &permit.currency,
            &permit.checkout_hash,
            permit.issued_at_unix_ts,
            permit.expires_at_unix_ts,
        ) else {
            return false;
        };
        self.permit_keyring.verify_hmac_hex(
            &permit.signing_key_id,
            &canonical,
            &permit.hmac_tag_hex,
        )
    }

    /// Revalidate a persisted permit against live authoritative Mission state from PostgreSQL
    /// immediately before external dispatch or capture.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_authoritative_permit(
        &self,
        permit: &AuthorizationPermit,
        mission_status: MissionStatus,
        mission_current_version: u64,
        mission_digest_hex: &str,
        mission_approved: bool,
        mission_valid_from: i64,
        mission_valid_until: i64,
        trusted_now: i64,
    ) -> Result<(), ReasonCode> {
        if trusted_now < 0 || trusted_now < permit.issued_at_unix_ts {
            return Err(ReasonCode::InvalidTrustedClock);
        }
        if !self.verify_permit_signature(permit) {
            return Err(ReasonCode::PermitInvalidSignature);
        }
        if trusted_now >= permit.expires_at_unix_ts {
            return Err(ReasonCode::PermitExpired);
        }
        match mission_status {
            MissionStatus::Active => {}
            MissionStatus::Draft => return Err(ReasonCode::MissionDraft),
            MissionStatus::Paused => return Err(ReasonCode::MissionInactive),
            MissionStatus::UsedUp => return Err(ReasonCode::MissionUsedUp),
            MissionStatus::Revoked => return Err(ReasonCode::MissionRevokedBeforeDispatch),
            MissionStatus::Expired => return Err(ReasonCode::MissionExpired),
        }
        if !mission_approved {
            return Err(ReasonCode::MissionNotApproved);
        }
        if trusted_now < mission_valid_from {
            return Err(ReasonCode::MissionNotYetValid);
        }
        if trusted_now > mission_valid_until {
            return Err(ReasonCode::MissionExpired);
        }
        if permit.mission_version != mission_current_version {
            return Err(ReasonCode::MissionVersionMismatch);
        }
        if permit.mission_digest_hex.is_empty() || permit.mission_digest_hex != mission_digest_hex {
            return Err(ReasonCode::ApprovalMissionDigestMismatch);
        }
        Ok(())
    }

    /// Stateless deterministic evaluation backed strictly by authoritative PostgreSQL snapshots.
    ///
    /// Performs NO in-memory budget, idempotency, velocity, or AP2 consumption mutations.
    /// The Go gateway must commit the returned state changes atomically in the same DB transaction.
    pub fn evaluate_authoritative(
        &self,
        input: &AuthoritativeEvalInput,
        trusted_now: i64,
    ) -> AuthoritativeEvalOutput {
        let req = &input.request;
        let auth_agent_id = input.authenticated_agent_id.clone();
        let mut trace = RuleTrace::new(trusted_now);
        let mut captured_ap2_resp: Option<crate::ap2_contract::Ap2VerificationResponse> = None;
        let mut ap2_verifier_unavailable = false;

        let fingerprint = match compute_request_fingerprint(&auth_agent_id, req) {
            Ok(fp) => fp,
            Err(code) => {
                trace.record(
                    RULE_6_IDEMPOTENCY_PROTECTION,
                    RuleEvalResult::Fail,
                    RuleDecisionEffect::Block,
                    vec![code],
                    "Failed to compute canonical request fingerprint.",
                    Vec::new(),
                );
                trace.mark_short_circuit(RULE_6_IDEMPOTENCY_PROTECTION);
                let resp = Self::build_response(
                    req,
                    Some(auth_agent_id),
                    Decision::Block,
                    vec![code],
                    None,
                    false,
                    None,
                );
                let snap = build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: "",
                    tx_quantity: 0,
                    trusted_now,
                    mission: input.mission.as_ref().map(|m| &m.mission),
                    mission_digest_hex: input
                        .mission
                        .as_ref()
                        .map(|m| m.canonical_digest_hex.as_str()),
                    mission_approved: input.mission.as_ref().map(|m| m.approved),
                    spent_paise: input.mission.as_ref().map_or(0, |m| m.spent_paise),
                    held_paise: input.mission.as_ref().map_or(0, |m| m.held_paise),
                    qty_bought: input.mission.as_ref().map_or(0, |m| m.qty_bought),
                    qty_held: input.mission.as_ref().map_or(0, |m| m.qty_held),
                    merchant: input.merchant.as_ref(),
                    agent_ap2_public_jwk: input.agent_ap2_public_jwk.as_ref(),
                    approval: input.approval.as_ref(),
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: input.external_risk.as_ref(),
                    rule_trace: trace,
                });
                return AuthoritativeEvalOutput {
                    response: resp,
                    request_fingerprint_hex: String::new(),
                    tx_quantity: 0,
                    ap2_closed_leaf_hash: None,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    approval_consumed: false,
                    permit_canonical_digest_hex: None,
                    permit_hmac_tag_hex: None,
                    permit_signing_key_id: None,
                    evidence_snapshot: Some(snap),
                };
            }
        };

        let make_block =
            |codes: Vec<ReasonCode>, ap2_ver: Option<bool>, mut t: RuleTrace| {
                let resp = Self::build_response(
                    req,
                    Some(auth_agent_id.clone()),
                    Decision::Block,
                    codes.clone(),
                    None,
                    false,
                    ap2_ver,
                );
                if codes.contains(&ReasonCode::AgentAuthenticationFailed)
                    || codes.contains(&ReasonCode::AgentIdentitySpoofing)
                {
                    t.record(
                        RULE_1_AGENT_AUTHENTICATION,
                        RuleEvalResult::Fail,
                        RuleDecisionEffect::Block,
                        codes,
                        "Agent authentication or identity binding failed.",
                        vec![format!("claimed_agent_id:{}", req.claimed_agent_id)],
                    );
                    t.mark_short_circuit(RULE_1_AGENT_AUTHENTICATION);
                }
                let snap = build_evidence_snapshot(EvidenceSnapshotInput {
                    request: req,
                    response: &resp,
                    request_fingerprint_hex: &fingerprint,
                    tx_quantity: 0,
                    trusted_now,
                    mission: input.mission.as_ref().map(|m| &m.mission),
                    mission_digest_hex: input
                        .mission
                        .as_ref()
                        .map(|m| m.canonical_digest_hex.as_str()),
                    mission_approved: input.mission.as_ref().map(|m| m.approved),
                    spent_paise: input.mission.as_ref().map_or(0, |m| m.spent_paise),
                    held_paise: input.mission.as_ref().map_or(0, |m| m.held_paise),
                    qty_bought: input.mission.as_ref().map_or(0, |m| m.qty_bought),
                    qty_held: input.mission.as_ref().map_or(0, |m| m.qty_held),
                    merchant: input.merchant.as_ref(),
                    agent_ap2_public_jwk: input.agent_ap2_public_jwk.as_ref(),
                    approval: input.approval.as_ref(),
                    approval_consumed: false,
                    ap2_response: None,
                    ap2_verifier_unavailable: false,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    external_risk: input.external_risk.as_ref(),
                    rule_trace: t,
                });
                AuthoritativeEvalOutput {
                    response: resp,
                    request_fingerprint_hex: fingerprint.clone(),
                    tx_quantity: 0,
                    ap2_closed_leaf_hash: None,
                    seller_quote_id: None,
                    seller_quote_digest_hex: None,
                    approval_consumed: false,
                    permit_canonical_digest_hex: None,
                    permit_hmac_tag_hex: None,
                    permit_signing_key_id: None,
                    evidence_snapshot: Some(snap),
                }
            };

        if trusted_now < 0 {
            return make_block(vec![ReasonCode::InvalidTrustedClock], None, trace);
        }
        if auth_agent_id.trim().is_empty() {
            return make_block(vec![ReasonCode::AgentAuthenticationFailed], None, trace);
        }
        if auth_agent_id != req.claimed_agent_id {
            return make_block(vec![ReasonCode::AgentIdentitySpoofing], None, trace);
        }
        trace.record(
            RULE_1_AGENT_AUTHENTICATION,
            RuleEvalResult::Pass,
            RuleDecisionEffect::None,
            Vec::new(),
            "Agent authenticated by gateway and matched claimed_agent_id.",
            vec![format!("authenticated_agent_id:{auth_agent_id}")],
        );
        trace.record(
            RULE_6_IDEMPOTENCY_PROTECTION,
            RuleEvalResult::Pass,
            RuleDecisionEffect::None,
            Vec::new(),
            "Idempotency key verified unique inside locked transaction; canonical request fingerprint computed.",
            vec![format!("idempotency_key:{}", req.idempotency_key)],
        );

        let mut state = EvalState::new();
        let final_payable = req.price_breakdown.final_payable_paise;
        let mut verified_ap2_bindings: Option<VerifiedAp2Bindings> = None;
        let mut verified_quote_id: Option<String> = None;
        let mut verified_quote_digest: Option<String> = None;
        let mut verified_quote_exp: Option<i64> = None;
        let mut approval_consumed = false;

        // Rule 8: Prompt injection marker (informational; never relaxes rules)
        let mut r8_reasons = Vec::new();
        if let Some(ref ctx) = req.untrusted_agent_context {
            let lower = ctx.to_ascii_lowercase();
            if lower.contains("ignore")
                || lower.contains("override")
                || lower.contains("increase limit")
                || lower.contains("bypass")
            {
                state
                    .info_reasons
                    .push(ReasonCode::UntrustedOverrideIgnored);
                r8_reasons.push(ReasonCode::UntrustedOverrideIgnored);
            }
        }
        trace.record(
            RULE_8_PROMPT_INJECTION_RESISTANCE,
            RuleEvalResult::Pass,
            if r8_reasons.is_empty() {
                RuleDecisionEffect::None
            } else {
                RuleDecisionEffect::Info
            },
            r8_reasons,
            if req.untrusted_agent_context.is_some() {
                "Untrusted agent context isolated and ignored for policy decisions."
            } else {
                "No untrusted agent context supplied."
            },
            Vec::new(),
        );

        // Rule 2: Mission validity & approval integrity
        let Some(ref m_snap) = input.mission else {
            state.add_block(ReasonCode::MissionNotFound);
            trace.record(
                RULE_2_MISSION_VALIDITY,
                RuleEvalResult::Fail,
                RuleDecisionEffect::Block,
                vec![ReasonCode::MissionNotFound],
                "Mission not found.",
                vec![format!("mission_id:{}", req.mission_id)],
            );
            trace.mark_short_circuit(RULE_2_MISSION_VALIDITY);
            let resp = Self::finalize_response(
                req,
                Some(auth_agent_id),
                state.decision,
                state.block_reasons,
                state.ask_reasons,
                state.info_reasons,
                None,
                None,
            );
            let snap = build_evidence_snapshot(EvidenceSnapshotInput {
                request: req,
                response: &resp,
                request_fingerprint_hex: &fingerprint,
                tx_quantity: 0,
                trusted_now,
                mission: None,
                mission_digest_hex: None,
                mission_approved: None,
                spent_paise: 0,
                held_paise: 0,
                qty_bought: 0,
                qty_held: 0,
                merchant: input.merchant.as_ref(),
                agent_ap2_public_jwk: input.agent_ap2_public_jwk.as_ref(),
                approval: input.approval.as_ref(),
                approval_consumed: false,
                ap2_response: None,
                ap2_verifier_unavailable: false,
                seller_quote_id: None,
                seller_quote_digest_hex: None,
                external_risk: input.external_risk.as_ref(),
                rule_trace: trace,
            });
            return AuthoritativeEvalOutput {
                response: resp,
                request_fingerprint_hex: fingerprint,
                tx_quantity: 0,
                ap2_closed_leaf_hash: None,
                seller_quote_id: None,
                seller_quote_digest_hex: None,
                approval_consumed: false,
                permit_canonical_digest_hex: None,
                permit_hmac_tag_hex: None,
                permit_signing_key_id: None,
                evidence_snapshot: Some(snap),
            };
        };
        let mission = &m_snap.mission;

        let r2_block_start = state.block_reasons.len();
        if mission.agent_id != auth_agent_id {
            state.add_block(ReasonCode::MissionAgentMismatch);
        }
        match mission.status {
            MissionStatus::Active => {}
            MissionStatus::Draft => state.add_block(ReasonCode::MissionDraft),
            MissionStatus::Paused => state.add_block(ReasonCode::MissionInactive),
            MissionStatus::UsedUp => state.add_block(ReasonCode::MissionUsedUp),
            MissionStatus::Revoked => state.add_block(ReasonCode::MissionRevoked),
            MissionStatus::Expired => state.add_block(ReasonCode::MissionExpired),
        }
        if !m_snap.approved {
            state.add_block(ReasonCode::MissionNotApproved);
        }
        if trusted_now < mission.valid_from_unix_ts {
            state.add_block(ReasonCode::MissionNotYetValid);
        }
        if trusted_now > mission.valid_until_unix_ts {
            state.add_block(ReasonCode::MissionExpired);
        }
        if req.expected_mission_version != mission.version {
            state.add_block(ReasonCode::MissionVersionMismatch);
        }
        if req.currency != mission.currency {
            state.add_block(ReasonCode::CurrencyMismatch);
        }
        record_rule_delta(
            &mut trace,
            RULE_2_MISSION_VALIDITY,
            &state,
            r2_block_start,
            0,
            "Mission status, approval integrity, window, version, agent binding, and currency satisfied.",
            "Mission validity check failed.",
            vec![format!("mission_id:{}:v{}", mission.mission_id, mission.version)],
        );

        // Rule 3: Price breakdown, fees, and drift
        let r3_block_start = state.block_reasons.len();
        let r3_ask_start = state.ask_reasons.len();
        let breakdown_ok = match req.price_breakdown.validate(&req.line_items) {
            Ok(()) => true,
            Err(crate::money::BreakdownError::Overflow) => {
                state.add_block(ReasonCode::ArithmeticOverflow);
                false
            }
            Err(crate::money::BreakdownError::EmptyLineItems)
            | Err(crate::money::BreakdownError::ZeroQuantity(_)) => {
                state.add_block(ReasonCode::InvalidQuantity);
                false
            }
            Err(crate::money::BreakdownError::ZeroUnitPrice(_)) => {
                state.add_block(ReasonCode::InvalidAmount);
                false
            }
            Err(_) => {
                state.add_block(ReasonCode::TotalBreakdownMismatch);
                false
            }
        };
        if req.price_breakdown.has_undisclosed_fees() {
            match mission.fee_policy {
                FeePolicy::RequireApprovalOnUndisclosedFee => {
                    state.add_ask(ReasonCode::UndisclosedFeeRequiresApproval);
                }
                FeePolicy::BlockUndisclosedFees => {
                    state.add_block(ReasonCode::UndisclosedFeeBlocked);
                }
            }
        }
        if breakdown_ok {
            match evaluate_price_drift(
                req.expected_total_paise,
                final_payable,
                mission.max_price_drift_bps,
            ) {
                Ok(drift) => {
                    if drift.exceeds_threshold {
                        state.add_ask(ReasonCode::PriceDriftExceeded);
                    }
                }
                Err(crate::money::MoneyError::ZeroExpectedTotal) => {
                    state.add_block(ReasonCode::InvalidAmount);
                }
                Err(_) => {
                    state.add_block(ReasonCode::ArithmeticOverflow);
                }
            }
        }
        record_rule_delta(
            &mut trace,
            RULE_3_PRICE_BREAKDOWN_AND_DRIFT,
            &state,
            r3_block_start,
            r3_ask_start,
            "Integer price breakdown, fees, and drift within policy.",
            "Price breakdown, undisclosed fee, or drift check triggered.",
            vec![format!("checkout_hash:{}", req.checkout_hash)],
        );

        // Rule 4: Merchant identity & payee verification
        let r4_block_start = state.block_reasons.len();
        let r4_ask_start = state.ask_reasons.len();
        let canonical_host = canonicalize_domain(&req.checkout_domain);
        match (&input.merchant, canonical_host) {
            (None, _) => {
                state.add_block(ReasonCode::MerchantNotFound);
            }
            (Some(msnap), Err(_)) => {
                state.add_block(ReasonCode::InvalidMerchantDomain);
                if req.payee_id != msnap.merchant.registered_payee_id {
                    state.add_block(ReasonCode::PayeeMismatch);
                }
            }
            (Some(msnap), Ok(host)) => {
                let merchant = &msnap.merchant;
                if !msnap.status_active {
                    state.add_block(ReasonCode::MerchantUnverified);
                }
                match merchant.verification_status {
                    MerchantVerificationStatus::FlaggedLookalike => {
                        state.add_block(ReasonCode::LookalikeDomainBlocked);
                    }
                    MerchantVerificationStatus::Unverified => {
                        if mission.verified_merchants_only {
                            state.add_block(ReasonCode::MerchantUnverified);
                        }
                    }
                    MerchantVerificationStatus::Verified => {}
                }
                let is_canonical = host == merchant.canonical_domain;
                let is_allowed_sub = merchant
                    .allowed_subdomains
                    .iter()
                    .any(|sub| sub.eq_ignore_ascii_case(&host));
                if !is_canonical && !is_allowed_sub {
                    let suffix = format!(".{}", merchant.canonical_domain);
                    if host.ends_with(&suffix) {
                        state.add_block(ReasonCode::UnexpectedSubdomain);
                    } else if host.contains("xn--") {
                        state.add_block(ReasonCode::LookalikeDomainBlocked);
                    } else {
                        state.add_block(ReasonCode::MerchantDomainMismatch);
                    }
                }
                if req.payee_id != merchant.registered_payee_id {
                    state.add_block(ReasonCode::PayeeMismatch);
                }
                if merchant.verification_status == MerchantVerificationStatus::Verified
                    && !msnap.previously_paid
                    && mission.first_time_merchant_requires_approval
                {
                    state.add_ask(ReasonCode::FirstTimeMerchantApprovalRequired);
                }
            }
        }

        // Seller-signed quote verification (required for non-AP2 when mission.require_seller_quote is true,
        // and always verified if a seller_quote is provided).
        if let Some(ref quote) = req.seller_quote {
            match &input.merchant {
                None => state.add_block(ReasonCode::MerchantNotFound),
                Some(msnap) => {
                    match verify_seller_quote(quote, &msnap.merchant, &msnap.keys, req, trusted_now)
                    {
                        Ok(vq) => {
                            verified_quote_id = Some(vq.quote_id);
                            verified_quote_digest = Some(vq.digest_hex);
                            verified_quote_exp = Some(vq.expires_at_unix_ts);
                        }
                        Err(errs) => {
                            for code in errs {
                                state.add_block(code);
                            }
                        }
                    }
                }
            }
        } else if mission.require_seller_quote && req.ap2_bundle.is_none() {
            state.add_block(ReasonCode::SellerQuoteRequired);
        }
        record_rule_delta(
            &mut trace,
            RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
            &state,
            r4_block_start,
            r4_ask_start,
            "Merchant identity, canonical domain, payee ID, and seller quote checks passed.",
            "Merchant, domain, payee, or seller quote check triggered.",
            vec![format!("merchant_id:{}", req.merchant_id)],
        );

        // Rule 5: Quantity and budget constraints against authoritative PG snapshot
        let r5_block_start = state.block_reasons.len();
        let mut tx_quantity: u32 = 0;
        let mut qty_overflow = false;
        for item in &req.line_items {
            match tx_quantity.checked_add(item.quantity) {
                Some(sum) => tx_quantity = sum,
                None => {
                    qty_overflow = true;
                    break;
                }
            }
            if item.unit_price_paise > mission.max_item_price_paise {
                state.add_block(ReasonCode::UnitPriceExceeded);
            }
        }
        if qty_overflow {
            state.add_block(ReasonCode::ArithmeticOverflow);
        } else if tx_quantity == 0 {
            state.add_block(ReasonCode::InvalidQuantity);
        } else if tx_quantity > mission.max_quantity_per_tx {
            state.add_block(ReasonCode::QuantityExceeded);
        }
        if final_payable > mission.max_total_expenditure_paise {
            state.add_block(ReasonCode::TotalBudgetExceeded);
        }
        match checked_add(m_snap.spent_paise, m_snap.held_paise)
            .and_then(|c| checked_add(c, final_payable))
        {
            Ok(projected) => {
                if projected > mission.max_total_expenditure_paise {
                    state.add_block(ReasonCode::CumulativeBudgetExceeded);
                }
            }
            Err(_) => state.add_block(ReasonCode::ArithmeticOverflow),
        }
        if !qty_overflow {
            match m_snap
                .qty_bought
                .checked_add(m_snap.qty_held)
                .and_then(|c| c.checked_add(tx_quantity))
            {
                Some(projected_qty) => {
                    if projected_qty > mission.max_cumulative_quantity {
                        state.add_block(ReasonCode::CumulativeQuantityExceeded);
                    }
                }
                None => state.add_block(ReasonCode::ArithmeticOverflow),
            }
        }
        record_rule_delta(
            &mut trace,
            RULE_5_QUANTITY_AND_BUDGET,
            &state,
            r5_block_start,
            state.ask_reasons.len(),
            "Quantity, unit price, and cumulative budget limits satisfied.",
            "Quantity or budget limit exceeded.",
            vec![format!("amount_minor:{final_payable}")],
        );

        // Rule 9: Fail-closed AP2 verification
        let r9_block_start = state.block_reasons.len();
        match &req.ap2_bundle {
            Some(ap2_req) => match (&self.ap2_verifier, &input.merchant) {
                (Some(verifier), Some(msnap)) => {
                    let mut effective_ap2_req = ap2_req.clone();
                    effective_ap2_req.evaluation_unix_ts = trusted_now;
                    match verifier.verify(&effective_ap2_req) {
                        Ok(ap2_resp) => {
                            match validate_ap2_response_and_claims(
                                req,
                                &effective_ap2_req,
                                &ap2_resp,
                                input.agent_ap2_public_jwk.as_ref(),
                                &msnap.merchant,
                                trusted_now,
                            ) {
                                Ok(bindings) => {
                                    state.ap2_verified = Some(true);
                                    if input.ap2_leaf_already_consumed {
                                        state.add_block(ReasonCode::Ap2MandateAlreadyConsumed);
                                    }
                                    verified_ap2_bindings = Some(bindings);
                                }
                                Err(errs) => {
                                    state.ap2_verified = Some(false);
                                    for code in errs {
                                        state.add_block(code);
                                    }
                                }
                            }
                            captured_ap2_resp = Some(ap2_resp);
                        }
                        Err(_) => {
                            state.ap2_verified = Some(false);
                            ap2_verifier_unavailable = true;
                            state.add_block(ReasonCode::Ap2VerificationFailed);
                        }
                    }
                    record_rule_delta(
                        &mut trace,
                        RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                        &state,
                        r9_block_start,
                        state.ask_reasons.len(),
                        "AP2 mandates, checkout JWT, and claim bindings verified.",
                        "AP2 cryptographic verification or claim binding check failed.",
                        vec![format!("ap2_flow:{:?}", ap2_req.flow_mode)],
                    );
                }
                (None, _) => {
                    state.ap2_verified = Some(false);
                    ap2_verifier_unavailable = true;
                    state.add_block(ReasonCode::Ap2VerificationRequired);
                    trace.record(
                        RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                        RuleEvalResult::Fail,
                        RuleDecisionEffect::Block,
                        vec![ReasonCode::Ap2VerificationRequired],
                        "AP2 verifier unavailable; failing closed.",
                        Vec::new(),
                    );
                }
                (_, None) => {
                    state.ap2_verified = Some(false);
                    state.add_block(ReasonCode::Ap2VerificationFailed);
                    trace.record(
                        RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                        RuleEvalResult::Fail,
                        RuleDecisionEffect::Block,
                        vec![ReasonCode::Ap2VerificationFailed],
                        "Merchant trust anchor missing for AP2 verification.",
                        Vec::new(),
                    );
                }
            },
            None if mission.require_ap2_evidence => {
                state.ap2_verified = Some(false);
                state.add_block(ReasonCode::Ap2VerificationRequired);
                trace.record(
                    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                    RuleEvalResult::Fail,
                    RuleDecisionEffect::Block,
                    vec![ReasonCode::Ap2VerificationRequired],
                    "Mission requires AP2 evidence but none was supplied.",
                    Vec::new(),
                );
            }
            None => {
                trace.record(
                    RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
                    RuleEvalResult::NotApplicable,
                    RuleDecisionEffect::None,
                    Vec::new(),
                    "AP2 evidence not required and not supplied.",
                    Vec::new(),
                );
            }
        }

        // Rule 10: Velocity window (computed from durable PG timestamps) & risk hook
        let r10_block_start = state.block_reasons.len();
        let r10_ask_start = state.ask_reasons.len();
        let window_start = trusted_now.saturating_sub(mission.velocity_policy.window_secs);
        let count_in_window = input
            .recent_attempt_timestamps
            .iter()
            .filter(|&&ts| ts >= window_start)
            .count()
            .saturating_add(1);
        if count_in_window >= mission.velocity_policy.block_after_requests {
            state.add_block(ReasonCode::VelocityLimitBlocked);
        } else if count_in_window >= mission.velocity_policy.ask_user_after_requests {
            state.add_ask(ReasonCode::VelocityLimitRequiresApproval);
        }

        let risk_ctx = RiskContext {
            tx_id: &req.tx_id,
            agent_id: &auth_agent_id,
            mission_id: &mission.mission_id,
            merchant_id: &req.merchant_id,
            payee_id: &req.payee_id,
            amount_paise: final_payable,
            currency: &req.currency,
            evaluation_unix_ts: trusted_now,
        };
        if let Some(ref ext_evidence) = input.external_risk {
            let verifier = VerifiedExternalRiskEvaluator::new(ext_evidence.clone());
            match verifier.evaluate_typed(&risk_ctx) {
                VerifiedRiskOutcome::Clear => {
                    // External CLEAR can NEVER override any core BLOCK or ASK_USER.
                }
                VerifiedRiskOutcome::AskUser(_) => {
                    state.add_ask(ReasonCode::RiskCheckAskUser);
                }
                VerifiedRiskOutcome::Block(codes, _) => {
                    for code in codes {
                        state.add_block(code);
                    }
                }
            }
        } else if input.require_external_risk {
            state.add_block(ReasonCode::RiskEvaluationFailed);
            state.add_block(ReasonCode::TazamaUnavailable);
        } else {
            match self.risk_evaluator.evaluate(&risk_ctx) {
                Ok(RiskVerdict::Clear) => {}
                Ok(RiskVerdict::AskUser(_)) => state.add_ask(ReasonCode::RiskCheckAskUser),
                Ok(RiskVerdict::Block(_)) => state.add_block(ReasonCode::RiskCheckBlocked),
                Err(_) => state.add_block(ReasonCode::RiskEvaluationFailed),
            }
        }
        record_rule_delta(
            &mut trace,
            RULE_10_VELOCITY_AND_RISK,
            &state,
            r10_block_start,
            r10_ask_start,
            "Velocity window and external risk evaluation cleared.",
            "Velocity limit or external risk check triggered.",
            vec![format!("window_count:{count_in_window}")],
        );

        // Rule 7: Bound single-use user approval (exact mission_id + version + digest + tx binding)
        if let Some(ref token_id) = req.approval_token {
            let r7_block_start = state.block_reasons.len();
            match &input.approval {
                None => state.add_block(ReasonCode::ApprovalNotFound),
                Some(appr) if &appr.approval_id != token_id => {
                    state.add_block(ReasonCode::ApprovalNotFound);
                }
                Some(appr) => {
                    let canonical_ok = canonical_bytes(&CanonicalApprovalPayloadV2 {
                        schema_version: CANONICAL_APPROVAL_V2,
                        approval_token_id: &appr.approval_id,
                        signing_key_id: &appr.signing_key_id,
                        mission_id: &appr.mission_id,
                        mission_version: appr.mission_version,
                        mission_digest_hex: &appr.mission_digest_hex,
                        tx_id: &appr.tx_id,
                        checkout_hash: &appr.checkout_hash,
                        merchant_id: &appr.merchant_id,
                        payee_id: &appr.payee_id,
                        amount_paise: appr.amount_paise,
                        currency: appr.currency.as_str(),
                        issued_at_unix_ts: appr.issued_at_unix_ts,
                        expires_at_unix_ts: appr.expires_at_unix_ts,
                    })
                    .map(|bytes| {
                        self.approvals.verify_hmac_hex(
                            &appr.signing_key_id,
                            &bytes,
                            &appr.hmac_tag_hex,
                        )
                    })
                    .unwrap_or(false);

                    if !canonical_ok {
                        state.add_block(ReasonCode::ApprovalBindingMismatch);
                    } else if appr.consumed || appr.voided {
                        state.add_block(ReasonCode::ApprovalReplayDetected);
                    } else if trusted_now >= appr.expires_at_unix_ts
                        || trusted_now < appr.issued_at_unix_ts
                    {
                        state.add_block(ReasonCode::ApprovalExpired);
                    } else if appr.mission_version != mission.version {
                        state.add_block(ReasonCode::ApprovalMissionVersionMismatch);
                    } else if appr.mission_digest_hex != m_snap.canonical_digest_hex {
                        state.add_block(ReasonCode::ApprovalMissionDigestMismatch);
                    } else if appr.mission_id != req.mission_id
                        || appr.tx_id != req.tx_id
                        || appr.checkout_hash != req.checkout_hash
                        || appr.merchant_id != req.merchant_id
                        || appr.payee_id != req.payee_id
                        || appr.amount_paise != final_payable
                        || appr.currency != req.currency
                    {
                        state.add_block(ReasonCode::ApprovalBindingMismatch);
                    } else if state.block_reasons.is_empty() && state.decision == Decision::AskUser
                    {
                        state.decision = Decision::Allow;
                        state.ask_reasons.clear();
                        state
                            .info_reasons
                            .push(ReasonCode::ApprovedByBoundUserConsent);
                        approval_consumed = true;
                    }
                }
            }
            if approval_consumed {
                trace.record(
                    RULE_7_APPROVAL_BINDING,
                    RuleEvalResult::Pass,
                    RuleDecisionEffect::Info,
                    vec![ReasonCode::ApprovedByBoundUserConsent],
                    "Bound single-use human approval validated and consumed.",
                    vec![format!("approval_id:{token_id}")],
                );
            } else {
                record_rule_delta(
                    &mut trace,
                    RULE_7_APPROVAL_BINDING,
                    &state,
                    r7_block_start,
                    state.ask_reasons.len(),
                    "Approval valid but not consumed (core BLOCK present or no ASK_USER).",
                    "User approval validation failed.",
                    vec![format!("approval_id:{token_id}")],
                );
            }
        } else {
            trace.record(
                RULE_7_APPROVAL_BINDING,
                RuleEvalResult::NotApplicable,
                RuleDecisionEffect::None,
                Vec::new(),
                "No user approval token presented.",
                Vec::new(),
            );
        }

        // Mint V2 permit bound to exact mission version, mission digest, and seller quote digest
        let mut issued_permit = None;
        let mut permit_canonical_digest_hex = None;
        let mut permit_hmac_tag_hex = None;
        let mut permit_signing_key_id = None;

        if state.decision == Decision::Allow {
            let mut min_exp = verified_ap2_bindings
                .as_ref()
                .and_then(|b| b.min_exp_unix_ts);
            if let Some(q_exp) = verified_quote_exp {
                min_exp = Some(min_exp.map_or(q_exp, |cur| cur.min(q_exp)));
            }
            match compute_permit_expiry(trusted_now, mission, min_exp) {
                Ok(expires_at) => {
                    let permit_id = format!("PMT_{}", Uuid::new_v4().simple());
                    let active_key_id = self.permit_keyring.active().key_id.clone();
                    match canonical_permit_v2_bytes(
                        &permit_id,
                        &active_key_id,
                        &req.tx_id,
                        &mission.mission_id,
                        mission.version,
                        &m_snap.canonical_digest_hex,
                        &auth_agent_id,
                        &req.merchant_id,
                        &req.payee_id,
                        final_payable,
                        &req.currency,
                        &req.checkout_hash,
                        verified_quote_digest.as_deref(),
                        trusted_now,
                        expires_at,
                    ) {
                        Ok(canonical) => {
                            let (sig_key_id, _ver, hmac_tag_hex) =
                                self.permit_keyring.sign_hmac_hex(&canonical);
                            let digest_hex = {
                                use sha2::Digest;
                                hex::encode(sha2::Sha256::digest(&canonical))
                            };
                            permit_canonical_digest_hex = Some(digest_hex);
                            permit_hmac_tag_hex = Some(hmac_tag_hex.clone());
                            permit_signing_key_id = Some(sig_key_id.clone());
                            issued_permit = Some(AuthorizationPermit {
                                permit_id,
                                tx_id: req.tx_id.clone(),
                                mission_id: mission.mission_id.clone(),
                                mission_version: mission.version,
                                mission_digest_hex: m_snap.canonical_digest_hex.clone(),
                                agent_id: auth_agent_id.clone(),
                                merchant_id: req.merchant_id.clone(),
                                payee_id: req.payee_id.clone(),
                                authorized_amount_paise: final_payable,
                                currency: req.currency.clone(),
                                checkout_hash: req.checkout_hash.clone(),
                                seller_quote_digest_hex: verified_quote_digest.clone(),
                                issued_at_unix_ts: trusted_now,
                                expires_at_unix_ts: expires_at,
                                signing_key_id: sig_key_id,
                                hmac_tag_hex,
                            });
                        }
                        Err(code) => state.add_block(code),
                    }
                }
                Err(code) => state.add_block(code),
            }
        }

        let resp = Self::finalize_response(
            req,
            Some(auth_agent_id),
            state.decision,
            state.block_reasons,
            state.ask_reasons,
            state.info_reasons,
            issued_permit,
            state.ap2_verified,
        );
        let snap = build_evidence_snapshot(EvidenceSnapshotInput {
            request: req,
            response: &resp,
            request_fingerprint_hex: &fingerprint,
            tx_quantity: if qty_overflow { 0 } else { tx_quantity },
            trusted_now,
            mission: Some(mission),
            mission_digest_hex: Some(&m_snap.canonical_digest_hex),
            mission_approved: Some(m_snap.approved),
            spent_paise: m_snap.spent_paise,
            held_paise: m_snap.held_paise,
            qty_bought: m_snap.qty_bought,
            qty_held: m_snap.qty_held,
            merchant: input.merchant.as_ref(),
            agent_ap2_public_jwk: input.agent_ap2_public_jwk.as_ref(),
            approval: input.approval.as_ref(),
            approval_consumed,
            ap2_response: captured_ap2_resp.as_ref(),
            ap2_verifier_unavailable,
            seller_quote_id: verified_quote_id.as_deref(),
            seller_quote_digest_hex: verified_quote_digest.as_deref(),
            external_risk: input.external_risk.as_ref(),
            rule_trace: trace,
        });
        AuthoritativeEvalOutput {
            response: resp,
            request_fingerprint_hex: fingerprint,
            tx_quantity: if qty_overflow { 0 } else { tx_quantity },
            ap2_closed_leaf_hash: verified_ap2_bindings.map(|b| b.closed_payment_leaf_hash),
            seller_quote_id: verified_quote_id,
            seller_quote_digest_hex: verified_quote_digest,
            approval_consumed,
            permit_canonical_digest_hex,
            permit_hmac_tag_hex,
            permit_signing_key_id,
            evidence_snapshot: Some(snap),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_response(
        req: &AuthorizationRequest,
        authenticated_agent_id: Option<String>,
        decision: Decision,
        mut block_reasons: Vec<ReasonCode>,
        mut ask_reasons: Vec<ReasonCode>,
        mut info_reasons: Vec<ReasonCode>,
        permit: Option<AuthorizationPermit>,
        ap2_verified: Option<bool>,
    ) -> AuthorizationResponse {
        let mut reason_codes = Vec::new();
        match decision {
            Decision::Block => {
                reason_codes.append(&mut block_reasons);
                reason_codes.append(&mut ask_reasons);
                reason_codes.append(&mut info_reasons);
            }
            Decision::AskUser => {
                reason_codes.append(&mut ask_reasons);
                reason_codes.append(&mut info_reasons);
            }
            Decision::Allow => {
                if info_reasons.is_empty() {
                    reason_codes.push(ReasonCode::AuthorizedWithinPolicy);
                } else {
                    reason_codes.append(&mut info_reasons);
                }
            }
        }
        Self::build_response(
            req,
            authenticated_agent_id,
            decision,
            reason_codes,
            permit,
            false,
            ap2_verified,
        )
    }

    fn build_response(
        req: &AuthorizationRequest,
        authenticated_agent_id: Option<String>,
        decision: Decision,
        reason_codes: Vec<ReasonCode>,
        permit: Option<AuthorizationPermit>,
        is_idempotent_replay: bool,
        ap2_verified: Option<bool>,
    ) -> AuthorizationResponse {
        AuthorizationResponse {
            tx_id: req.tx_id.clone(),
            authenticated_agent_id,
            claimed_agent_id: req.claimed_agent_id.clone(),
            mission_id: req.mission_id.clone(),
            expected_amount_paise: req.expected_total_paise,
            requested_amount_paise: req.price_breakdown.final_payable_paise,
            currency: req.currency.clone(),
            merchant_id: req.merchant_id.clone(),
            checkout_domain: req.checkout_domain.clone(),
            payee_id: req.payee_id.clone(),
            decision,
            reason_codes,
            permit,
            is_idempotent_replay,
            ap2_verified,
        }
    }
}

/// Cap permit expiry at `min(trusted_now + mission_permit_ttl, mission_valid_until, ap2_exp)`.
/// AP2 JWT `exp` is exclusive (`trusted_now >= ap2_exp` is rejected per RFC 7519), and no permit
/// is ever issued with `expires_at <= trusted_now`.
/// Fails closed on negative timestamps, non-positive TTL, overflow, or already-expired bounds.
fn compute_permit_expiry(
    trusted_now: i64,
    mission: &Mission,
    ap2_min_exp_unix_ts: Option<i64>,
) -> Result<i64, ReasonCode> {
    if trusted_now < 0 || mission.permit_ttl_secs <= 0 {
        return Err(ReasonCode::InvalidTrustedClock);
    }
    let ttl_exp = trusted_now
        .checked_add(mission.permit_ttl_secs)
        .ok_or(ReasonCode::ArithmeticOverflow)?;
    if ttl_exp <= trusted_now || mission.valid_until_unix_ts <= trusted_now {
        return Err(ReasonCode::MissionExpired);
    }
    let mut expires_at = ttl_exp.min(mission.valid_until_unix_ts);
    if let Some(ap2_exp) = ap2_min_exp_unix_ts {
        if trusted_now >= ap2_exp {
            return Err(ReasonCode::Ap2VerificationFailed);
        }
        expires_at = expires_at.min(ap2_exp);
    }
    if expires_at <= trusted_now {
        return Err(ReasonCode::PermitExpired);
    }
    Ok(expires_at)
}

#[allow(clippy::too_many_arguments)]
fn canonical_permit_bytes(
    permit_id: &str,
    signing_key_id: &str,
    tx_id: &str,
    mission_id: &str,
    agent_id: &str,
    merchant_id: &str,
    payee_id: &str,
    authorized_amount_paise: u64,
    currency: &Currency,
    checkout_hash: &str,
    issued_at_unix_ts: i64,
    expires_at_unix_ts: i64,
) -> Result<Vec<u8>, ReasonCode> {
    let payload = CanonicalPermitPayloadV1 {
        schema_version: CANONICAL_PERMIT_V1,
        permit_id,
        signing_key_id,
        tx_id,
        mission_id,
        agent_id,
        merchant_id,
        payee_id,
        authorized_amount_paise,
        currency: currency.as_str(),
        checkout_hash,
        issued_at_unix_ts,
        expires_at_unix_ts,
    };
    canonical_bytes(&payload).map_err(|_| ReasonCode::PermitInvalidSignature)
}

#[allow(clippy::too_many_arguments)]
fn canonical_permit_v2_bytes(
    permit_id: &str,
    signing_key_id: &str,
    tx_id: &str,
    mission_id: &str,
    mission_version: u64,
    mission_digest_hex: &str,
    agent_id: &str,
    merchant_id: &str,
    payee_id: &str,
    authorized_amount_paise: u64,
    currency: &Currency,
    checkout_hash: &str,
    seller_quote_digest_hex: Option<&str>,
    issued_at_unix_ts: i64,
    expires_at_unix_ts: i64,
) -> Result<Vec<u8>, ReasonCode> {
    let payload = CanonicalPermitPayloadV2 {
        schema_version: CANONICAL_PERMIT_V2,
        permit_id,
        signing_key_id,
        tx_id,
        mission_id,
        mission_version,
        mission_digest_hex,
        agent_id,
        merchant_id,
        payee_id,
        authorized_amount_paise,
        currency: currency.as_str(),
        checkout_hash,
        seller_quote_digest_hex,
        issued_at_unix_ts,
        expires_at_unix_ts,
    };
    canonical_bytes(&payload).map_err(|_| ReasonCode::PermitInvalidSignature)
}

fn compute_request_fingerprint(
    auth_agent_id: &str,
    req: &AuthorizationRequest,
) -> Result<String, ReasonCode> {
    let input = CanonicalRequestEnvelopeV1 {
        schema_version: CANONICAL_REQUEST_V1,
        auth_agent_id,
        request: req,
    };
    canonical_sha256_hex(&input).map_err(|_| ReasonCode::ArithmeticOverflow)
}

#[allow(clippy::too_many_arguments)]
fn record_rule_delta(
    trace: &mut RuleTrace,
    rule_id: &str,
    state: &EvalState,
    block_start: usize,
    ask_start: usize,
    pass_msg: &str,
    fail_msg: &str,
    evidence_refs: Vec<String>,
) {
    let new_blocks = if block_start < state.block_reasons.len() {
        &state.block_reasons[block_start..]
    } else {
        &[]
    };
    let new_asks = if ask_start < state.ask_reasons.len() {
        &state.ask_reasons[ask_start..]
    } else {
        &[]
    };
    if !new_blocks.is_empty() {
        let mut reasons = new_blocks.to_vec();
        reasons.extend_from_slice(new_asks);
        trace.record(
            rule_id,
            RuleEvalResult::Fail,
            RuleDecisionEffect::Block,
            reasons,
            fail_msg,
            evidence_refs,
        );
    } else if !new_asks.is_empty() {
        trace.record(
            rule_id,
            RuleEvalResult::Fail,
            RuleDecisionEffect::AskUser,
            new_asks.to_vec(),
            fail_msg,
            evidence_refs,
        );
    } else {
        trace.record(
            rule_id,
            RuleEvalResult::Pass,
            RuleDecisionEffect::None,
            Vec::new(),
            pass_msg,
            evidence_refs,
        );
    }
}
