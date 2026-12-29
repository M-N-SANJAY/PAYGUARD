//! Batch 3 tests for the Rust `RiskEvaluator` external Tazama boundary.

use ed25519_dalek::SigningKey;
use payguard_core::canonical::{canonical_bytes, CanonicalMissionPayloadV2, CANONICAL_MISSION_V2};
use payguard_core::crypto::{
    KeyPurpose, KeyRing, RuntimeKeyConfig, RuntimeMode, VersionedSecretKey,
};
use payguard_core::domain::{
    AuthorizationRequest, Decision, FeePolicy, LineItem, Mission, MissionStatus, ReasonCode,
    VelocityPolicy,
};
use payguard_core::engine::{
    AuthoritativeApprovalSnapshot, AuthoritativeEvalInput, AuthoritativeMerchantSnapshot,
    AuthoritativeMissionSnapshot, AuthorizationEngine,
};
use payguard_core::merchant::{MerchantRecord, MerchantVerificationStatus};
use payguard_core::money::{Currency, PriceBreakdown};
use payguard_core::quote::{
    canonical_seller_quote_digest_hex, sign_seller_quote, MerchantKeyRecord, MerchantKeyStatus,
    SellerQuotePayload,
};
use payguard_core::risk::{ExternalRiskEvidence, ExternalRiskVerdict};
use sha2::{Digest, Sha256};

fn make_engine() -> (AuthorizationEngine, KeyRing) {
    let agent_k = VersionedSecretKey::new("test-agt-v1", 1, [0x11; 32]).unwrap();
    let appr_k = VersionedSecretKey::new("test-appr-v1", 1, [0x22; 32]).unwrap();
    let pmt_k = VersionedSecretKey::new("test-pmt-v1", 1, [0x33; 32]).unwrap();
    let enc_k = VersionedSecretKey::new("test-enc-v1", 1, [0x44; 32]).unwrap();
    let appr_ring = KeyRing::from_single_key(KeyPurpose::ApprovalSigningHmac, appr_k.clone());
    let cfg = RuntimeKeyConfig {
        mode: RuntimeMode::Development,
        agent_auth_keys: KeyRing::from_single_key(KeyPurpose::AgentAuthHmac, agent_k),
        approval_signing_keys: KeyRing::from_single_key(KeyPurpose::ApprovalSigningHmac, appr_k),
        permit_signing_keys: KeyRing::from_single_key(KeyPurpose::PermitSigningHmac, pmt_k),
        data_encryption_keys: KeyRing::from_single_key(KeyPurpose::DataEncryptionAes256Gcm, enc_k),
    };
    (AuthorizationEngine::new_runtime(cfg), appr_ring)
}

fn mission_digest(m: &Mission, owner_id: &str) -> String {
    let payload = CanonicalMissionPayloadV2 {
        schema_version: CANONICAL_MISSION_V2,
        mission_id: &m.mission_id,
        owner_user_id: owner_id,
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
        require_seller_quote: m.require_seller_quote,
    };
    let bytes = canonical_bytes(&payload).unwrap();
    hex::encode(Sha256::digest(bytes))
}

fn make_base_input(now: i64) -> (AuthoritativeEvalInput, String) {
    let signing_key = SigningKey::from_bytes(&[0x55; 32]);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let mission = Mission {
        mission_id: "MIS_RISK_001".to_string(),
        agent_id: "AGT_001".to_string(),
        purpose: "Buy office supplies".to_string(),
        currency: Currency::inr(),
        max_item_price_paise: 100_000,
        max_total_expenditure_paise: 200_000,
        max_quantity_per_tx: 5,
        max_cumulative_quantity: 10,
        status: MissionStatus::Active,
        version: 1,
        verified_merchants_only: true,
        first_time_merchant_requires_approval: false,
        max_price_drift_bps: 300,
        fee_policy: FeePolicy::BlockUndisclosedFees,
        velocity_policy: VelocityPolicy {
            window_secs: 60,
            ask_user_after_requests: 5,
            block_after_requests: 10,
        },
        valid_from_unix_ts: now - 60,
        valid_until_unix_ts: now + 3600,
        permit_ttl_secs: 300,
        require_ap2_evidence: false,
        require_seller_quote: true,
    };
    let digest = mission_digest(&mission, "USR_001");
    let merchant = MerchantRecord {
        merchant_id: "MER_AMZN".to_string(),
        display_name: "Amazon India".to_string(),
        canonical_domain: "amazon.in".to_string(),
        allowed_subdomains: vec!["pay.amazon.in".to_string()],
        registered_payee_id: "PAYEE_AMZN".to_string(),
        verification_status: MerchantVerificationStatus::Verified,
        public_jwk: None,
    };
    let mkey = MerchantKeyRecord {
        key_id: "MER_AMZN-ed25519-v1".to_string(),
        key_version: 1,
        public_key_bytes: pub_bytes,
        status: MerchantKeyStatus::Active,
        expires_at_unix_ts: None,
    };
    let items = vec![LineItem {
        item_id: "ITEM_1".to_string(),
        title: "USB Cable".to_string(),
        quantity: 1,
        unit_price_paise: 50_000,
    }];
    let breakdown = PriceBreakdown {
        items_subtotal_paise: 50_000,
        tax_paise: 0,
        shipping_paise: 0,
        fees: vec![],
        discount_paise: 0,
        final_payable_paise: 50_000,
    };
    let quote_payload = SellerQuotePayload {
        quote_id: "Q_001".to_string(),
        merchant_id: "MER_AMZN".to_string(),
        checkout_domain: "amazon.in".to_string(),
        payee_id: "PAYEE_AMZN".to_string(),
        currency: Currency::inr(),
        line_items: items.clone(),
        price_breakdown: breakdown.clone(),
        total_paise: 50_000,
        issued_at_unix_ts: now - 10,
        expires_at_unix_ts: now + 300,
    };
    let checkout_hash =
        canonical_seller_quote_digest_hex("MER_AMZN-ed25519-v1", &quote_payload).unwrap();
    let quote = sign_seller_quote(&signing_key, "MER_AMZN-ed25519-v1", quote_payload).unwrap();
    let req = AuthorizationRequest {
        tx_id: "TX_RISK_001".to_string(),
        idempotency_key: "IDEM_RISK_001".to_string(),
        claimed_agent_id: "AGT_001".to_string(),
        mission_id: "MIS_RISK_001".to_string(),
        expected_mission_version: 1,
        merchant_id: "MER_AMZN".to_string(),
        checkout_domain: "amazon.in".to_string(),
        payee_id: "PAYEE_AMZN".to_string(),
        currency: Currency::inr(),
        expected_total_paise: 50_000,
        line_items: items,
        price_breakdown: breakdown,
        checkout_hash,
        evaluation_unix_ts: None,
        approval_token: None,
        untrusted_agent_context: None,
        ap2_bundle: None,
        seller_quote: Some(quote),
    };
    let input = AuthoritativeEvalInput {
        authenticated_agent_id: "AGT_001".to_string(),
        agent_ap2_public_jwk: None,
        mission: Some(AuthoritativeMissionSnapshot {
            mission,
            canonical_digest_hex: digest.clone(),
            approved: true,
            spent_paise: 0,
            held_paise: 0,
            qty_bought: 0,
            qty_held: 0,
        }),
        merchant: Some(AuthoritativeMerchantSnapshot {
            merchant,
            keys: vec![mkey],
            previously_paid: true,
            status_active: true,
        }),
        approval: None,
        recent_attempt_timestamps: vec![],
        ap2_leaf_already_consumed: false,
        external_risk: None,
        require_external_risk: true,
        request: req,
    };
    (input, digest)
}

fn clear_evidence(now: i64) -> ExternalRiskEvidence {
    ExternalRiskEvidence {
        policy_version: "payguard-tazama-policy-v1".to_string(),
        tx_id: "TX_RISK_001".to_string(),
        mission_id: "MIS_RISK_001".to_string(),
        merchant_id: "MER_AMZN".to_string(),
        payee_id: "PAYEE_AMZN".to_string(),
        amount_paise: 50_000,
        currency: Currency::inr(),
        verdict: ExternalRiskVerdict::Clear,
        tazama_evaluation_id: Some("EV_001".to_string()),
        tazama_msg_id: Some("MSG_001".to_string()),
        end_to_end_id: Some("E2E_001".to_string()),
        evaluated_at_unix_ts: now,
        max_age_secs: 30,
        detail: Some("NALT".to_string()),
    }
}

#[test]
fn clear_evidence_allows_valid_request() {
    let now = 1_750_000_000;
    let (engine, _) = make_engine();
    let (mut input, _) = make_base_input(now);
    input.external_risk = Some(clear_evidence(now));

    let out = engine.evaluate_authoritative(&input, now);
    assert_eq!(out.response.decision, Decision::Allow);
    assert!(out.response.permit.is_some());
}

#[test]
fn core_block_cannot_be_overridden_by_tazama_clear() {
    let now = 1_750_000_000;
    let (engine, _) = make_engine();
    let (mut input, _) = make_base_input(now);
    input.request.payee_id = "EVIL_PAYEE".to_string();
    input.external_risk = Some(clear_evidence(now));

    let out = engine.evaluate_authoritative(&input, now);
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out.response.permit.is_none());
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::PayeeMismatch));
}

#[test]
fn missing_required_external_risk_fails_closed() {
    let now = 1_750_000_000;
    let (engine, _) = make_engine();
    let (input, _) = make_base_input(now);

    let out = engine.evaluate_authoritative(&input, now);
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out.response.permit.is_none());
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::TazamaUnavailable));
}

#[test]
fn ask_user_escalates_and_resolves_with_bound_approval() {
    let now = 1_750_000_000;
    let (engine, appr_ring) = make_engine();
    let (mut input, digest) = make_base_input(now);
    let mut ev = clear_evidence(now);
    ev.verdict = ExternalRiskVerdict::AskUser;
    ev.detail = Some("ALRT score=300".to_string());
    input.external_risk = Some(ev);

    let out1 = engine.evaluate_authoritative(&input, now);
    assert_eq!(out1.response.decision, Decision::AskUser);
    assert!(out1
        .response
        .reason_codes
        .contains(&ReasonCode::RiskCheckAskUser));
    assert!(out1.response.permit.is_none());

    // Now supply valid bound approval; AskUser resolves to Allow.
    let key_id = appr_ring.active().key_id.clone();
    let payload = payguard_core::canonical::CanonicalApprovalPayloadV2 {
        schema_version: payguard_core::canonical::CANONICAL_APPROVAL_V2,
        approval_token_id: "APPR_1",
        signing_key_id: &key_id,
        mission_id: "MIS_RISK_001",
        mission_version: 1,
        mission_digest_hex: &digest,
        tx_id: "TX_RISK_001",
        checkout_hash: &input.request.checkout_hash,
        merchant_id: "MER_AMZN",
        payee_id: "PAYEE_AMZN",
        amount_paise: 50_000,
        currency: "INR",
        issued_at_unix_ts: now - 5,
        expires_at_unix_ts: now + 300,
    };
    let bytes = canonical_bytes(&payload).unwrap();
    let (sig_kid, _, tag_hex) = appr_ring.sign_hmac_hex(&bytes);
    input.request.approval_token = Some("APPR_1".to_string());
    input.approval = Some(AuthoritativeApprovalSnapshot {
        approval_id: "APPR_1".to_string(),
        mission_id: "MIS_RISK_001".to_string(),
        mission_version: 1,
        mission_digest_hex: digest,
        tx_id: "TX_RISK_001".to_string(),
        checkout_hash: input.request.checkout_hash.clone(),
        merchant_id: "MER_AMZN".to_string(),
        payee_id: "PAYEE_AMZN".to_string(),
        amount_paise: 50_000,
        currency: Currency::inr(),
        signing_key_id: sig_kid,
        hmac_tag_hex: tag_hex,
        issued_at_unix_ts: now - 5,
        expires_at_unix_ts: now + 300,
        consumed: false,
        voided: false,
    });

    let out2 = engine.evaluate_authoritative(&input, now);
    assert_eq!(out2.response.decision, Decision::Allow);
    assert!(out2.approval_consumed);
    assert!(out2.response.permit.is_some());
}

#[test]
fn failure_verdicts_all_fail_closed_with_zero_permit() {
    let now = 1_750_000_000;
    let (engine, _) = make_engine();
    let cases = vec![
        (ExternalRiskVerdict::Block, ReasonCode::RiskCheckBlocked),
        (
            ExternalRiskVerdict::Unavailable,
            ReasonCode::TazamaUnavailable,
        ),
        (ExternalRiskVerdict::Timeout, ReasonCode::TazamaTimeout),
        (
            ExternalRiskVerdict::Malformed,
            ReasonCode::TazamaMalformedResult,
        ),
        (
            ExternalRiskVerdict::CorrelationMismatch,
            ReasonCode::TazamaCorrelationMismatch,
        ),
        (
            ExternalRiskVerdict::Replayed,
            ReasonCode::TazamaReplayedResult,
        ),
        (ExternalRiskVerdict::Stale, ReasonCode::TazamaStaleResult),
        (
            ExternalRiskVerdict::CircuitOpen,
            ReasonCode::TazamaCircuitOpen,
        ),
        (
            ExternalRiskVerdict::UnknownOutcome,
            ReasonCode::TazamaMalformedResult,
        ),
    ];

    for (verdict, expected_code) in cases {
        let (mut input, _) = make_base_input(now);
        let mut ev = clear_evidence(now);
        ev.verdict = verdict;
        input.external_risk = Some(ev);
        let out = engine.evaluate_authoritative(&input, now);
        assert_eq!(
            out.response.decision,
            Decision::Block,
            "verdict {verdict:?} must BLOCK"
        );
        assert!(out.response.permit.is_none());
        assert!(
            out.response.reason_codes.contains(&expected_code),
            "verdict {verdict:?} expected {expected_code:?}, got {:?}",
            out.response.reason_codes
        );
    }
}

#[test]
fn tampered_evidence_binding_fields_fail_closed() {
    let now = 1_750_000_000;
    let (engine, _) = make_engine();

    for mutate in [
        |e: &mut ExternalRiskEvidence| e.tx_id = "TX_OTHER".to_string(),
        |e: &mut ExternalRiskEvidence| e.mission_id = "MIS_OTHER".to_string(),
        |e: &mut ExternalRiskEvidence| e.merchant_id = "MER_OTHER".to_string(),
        |e: &mut ExternalRiskEvidence| e.payee_id = "PAYEE_OTHER".to_string(),
        |e: &mut ExternalRiskEvidence| e.amount_paise = 50_001,
        |e: &mut ExternalRiskEvidence| e.currency = Currency::usd(),
    ] {
        let (mut input, _) = make_base_input(now);
        let mut ev = clear_evidence(now);
        mutate(&mut ev);
        input.external_risk = Some(ev);
        let out = engine.evaluate_authoritative(&input, now);
        assert_eq!(out.response.decision, Decision::Block);
        assert!(out.response.permit.is_none());
        assert!(out
            .response
            .reason_codes
            .contains(&ReasonCode::TazamaCorrelationMismatch));
    }

    // Stale evidence timestamp
    let (mut input, _) = make_base_input(now);
    let mut ev = clear_evidence(now - 120);
    ev.max_age_secs = 30;
    input.external_risk = Some(ev);
    let out = engine.evaluate_authoritative(&input, now);
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::TazamaStaleResult));

    // Missing evaluation ID on CLEAR
    let (mut input, _) = make_base_input(now);
    let mut ev = clear_evidence(now);
    ev.tazama_evaluation_id = None;
    input.external_risk = Some(ev);
    let out = engine.evaluate_authoritative(&input, now);
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::TazamaMalformedResult));
}
