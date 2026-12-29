//! Rule-by-rule unit tests, boundary/overflow tests, domain checks, and adapter defense tests.

use payguard_core::ap2_bridge::{
    canonical_ec_jwk_fingerprint, compute_closed_mandate_leaf_hash, sha256_b64url, Ap2Verifier,
    StaticAp2Verifier,
};
use payguard_core::ap2_contract::{
    Ap2ArtifactsPayload, Ap2FlowMode, Ap2VerificationRequest, Ap2VerificationResponse,
    TrustedKeysPayload, VerifiedAp2Evidence, VerifiedLineItem, VerifiedTotalEntry,
    AP2_CONTRACT_VERSION,
};
use payguard_core::auth::{AgentCredential, ApprovalBindingParams, PrincipalRole};
use payguard_core::domain::{
    AuthorizationRequest, Decision, FeePolicy, LineItem, MissionStatus, ReasonCode,
};
use payguard_core::fixtures::{
    agent_001_credential, agent_002_credential, base_valid_request, build_default_engine,
    human_user_credential, mission_001, BASE_EVAL_TS, MERCHANT_AMAZON_IN, MISSION_001_ID,
    MISSION_VALID_FROM_TS, MISSION_VALID_UNTIL_TS, PAYEE_AMAZON_IN, TEST_AGENT_001_SECRET,
};
use payguard_core::merchant::canonicalize_domain;
use payguard_core::money::{
    checked_add, checked_mul_qty, checked_sub, evaluate_price_drift, format_minor_units, Currency,
    FeeEntry, MoneyError, PriceBreakdown,
};
use payguard_core::payment_lifecycle::{
    ExecutionResult, PermitState, SimulatedPaymentProvider, SimulatedProviderMode,
};
use payguard_core::risk::{RiskVerdict, StaticRiskEvaluator};

#[test]
fn currency_validation_rejects_malformed_codes() {
    assert!(Currency::try_new("INR").is_ok());
    assert!(Currency::try_new("USD").is_ok());
    assert!(Currency::try_new("inr").is_err());
    assert!(Currency::try_new("US").is_err());
    assert!(Currency::try_new("IN1").is_err());
}

#[test]
fn integer_money_formatting_and_overflow_checks() {
    assert_eq!(
        format_minor_units(104_000, &Currency::inr()),
        "₹1,040.00 (104000 paise)"
    );
    assert_eq!(format_minor_units(5, &Currency::inr()), "₹0.05 (5 paise)");
    assert_eq!(checked_add(u64::MAX, 1), Err(MoneyError::Overflow));
    assert_eq!(checked_sub(0, 1), Err(MoneyError::Underflow));
    assert_eq!(checked_mul_qty(u64::MAX, 2), Err(MoneyError::Overflow));
}

#[test]
fn price_drift_exact_boundaries() {
    // 0% drift
    let d0 = evaluate_price_drift(100_000, 100_000, 300).unwrap();
    assert!(!d0.exceeds_threshold);
    assert_eq!(d0.delta_paise, 0);

    // 1% drift
    let d1 = evaluate_price_drift(100_000, 101_000, 300).unwrap();
    assert!(!d1.exceeds_threshold);
    assert_eq!(d1.drift_bps_truncated, 100);

    // Exactly 3% drift (300 bps)
    let d3 = evaluate_price_drift(100_000, 103_000, 300).unwrap();
    assert!(!d3.exceeds_threshold);
    assert_eq!(d3.drift_bps_truncated, 300);
    assert!(!d3.has_fractional_bps_remainder);

    // 3.001% drift (30_010 / 1_000_000) -> MUST exceed 300 bps!
    let d3001 = evaluate_price_drift(1_000_000, 1_030_010, 300).unwrap();
    assert!(d3001.exceeds_threshold);
    assert_eq!(d3001.drift_bps_truncated, 300);
    assert!(d3001.has_fractional_bps_remainder);

    // 3.01% drift
    let d301 = evaluate_price_drift(100_000, 103_010, 300).unwrap();
    assert!(d301.exceeds_threshold);

    // Negative drift
    let dneg = evaluate_price_drift(100_000, 90_000, 300).unwrap();
    assert!(!dneg.exceeds_threshold);
    assert_eq!(dneg.delta_paise, -10_000);

    // Zero expected rejected
    assert_eq!(
        evaluate_price_drift(0, 100, 300),
        Err(MoneyError::ZeroExpectedTotal)
    );
}

#[test]
fn domain_canonicalization_hardening() {
    assert_eq!(
        canonicalize_domain("https://AMAZON.IN.").unwrap(),
        "amazon.in"
    );
    assert_eq!(canonicalize_domain("amazon.in.").unwrap(), "amazon.in");
    assert!(canonicalize_domain("amazon.in..").is_err());
    assert!(canonicalize_domain("http://amazon.in").is_err());
    assert!(canonicalize_domain("https://amazon.in@evil.example").is_err());
    assert!(canonicalize_domain("https://127.0.0.1").is_err());
    assert!(canonicalize_domain("amazon .in").is_err());
    // Cyrillic 'а' homograph -> punycode xn--
    let homo = canonicalize_domain("https://аmazon.in").unwrap();
    assert!(homo.starts_with("xn--"), "expected punycode, got {homo}");
}

#[test]
fn rule_01_auth_rejects_bad_secret_and_spoofing() {
    let mut engine = build_default_engine();
    let req = base_valid_request("R1_1", "I1_1");
    let bad = AgentCredential {
        presenting_id: "AGENT_001".to_string(),
        secret_token: "wrong-secret".to_string(),
    };
    let r_bad = engine.evaluate_at(&bad, &req, BASE_EVAL_TS);
    assert_eq!(r_bad.decision, Decision::Block);
    assert!(r_bad
        .reason_codes
        .contains(&ReasonCode::AgentAuthenticationFailed));

    let r_spoof = engine.evaluate_at(&agent_002_credential(), &req, BASE_EVAL_TS);
    assert_eq!(r_spoof.decision, Decision::Block);
    assert!(r_spoof
        .reason_codes
        .contains(&ReasonCode::AgentIdentitySpoofing));
}

#[test]
fn rule_02_mission_validity_and_version_boundaries() {
    let cred = agent_001_credential();

    // Missing mission
    let mut e = build_default_engine();
    let mut r = base_valid_request("R2_MISS", "I2_MISS");
    r.mission_id = "MISSION_NONE".to_string();
    assert!(e
        .evaluate_at(&cred, &r, BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::MissionNotFound));

    // Paused mission
    let mut e_paused = build_default_engine();
    let mut mp = mission_001();
    mp.status = MissionStatus::Paused;
    e_paused.register_mission(mp);
    assert!(e_paused
        .evaluate_at(&cred, &base_valid_request("R2_P", "I2_P"), BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::MissionInactive));

    // Window boundaries driven by trusted host clock:
    // valid_from - 1 (BLOCK), valid_from (ALLOW), valid_until - 1 (ALLOW with expires_at == valid_until),
    // valid_until (BLOCK — no zero-lifetime permit), valid_until + 1 (BLOCK).
    let mut e_win = build_default_engine();
    let rb = base_valid_request("R2_B", "I2_B");
    assert!(e_win
        .evaluate_at(&cred, &rb, MISSION_VALID_FROM_TS - 1)
        .reason_codes
        .contains(&ReasonCode::MissionNotYetValid));

    let rf = base_valid_request("R2_F", "I2_F");
    assert_eq!(
        e_win
            .evaluate_at(&cred, &rf, MISSION_VALID_FROM_TS)
            .decision,
        Decision::Allow
    );

    let mut e_win2 = build_default_engine();
    let ru_before = base_valid_request("R2_UB", "I2_UB");
    let res_before = e_win2.evaluate_at(&cred, &ru_before, MISSION_VALID_UNTIL_TS - 1);
    assert_eq!(res_before.decision, Decision::Allow);
    assert_eq!(
        res_before.permit.as_ref().unwrap().expires_at_unix_ts,
        MISSION_VALID_UNTIL_TS
    );

    let mut e_win3 = build_default_engine();
    let ru = base_valid_request("R2_U", "I2_U");
    let res_at_end = e_win3.evaluate_at(&cred, &ru, MISSION_VALID_UNTIL_TS);
    assert_eq!(res_at_end.decision, Decision::Block);
    assert!(res_at_end
        .reason_codes
        .contains(&ReasonCode::MissionExpired));
    assert!(res_at_end.permit.is_none());

    let ra = base_valid_request("R2_A", "I2_A");
    assert!(e_win3
        .evaluate_at(&cred, &ra, MISSION_VALID_UNTIL_TS + 1)
        .reason_codes
        .contains(&ReasonCode::MissionExpired));

    // Mission version mismatch
    let mut e_ver = build_default_engine();
    let mut mv = mission_001();
    mv.version = 2;
    e_ver.register_mission(mv);
    let r_ver = e_ver.evaluate_at(&cred, &base_valid_request("R2_V", "I2_V"), BASE_EVAL_TS);
    assert_eq!(r_ver.decision, Decision::Block);
    assert!(r_ver
        .reason_codes
        .contains(&ReasonCode::MissionVersionMismatch));
}

#[test]
fn rule_03_overflow_and_breakdown_mismatch() {
    let mut engine = build_default_engine();
    let cred = agent_001_credential();

    // Overflow in unit_price * quantity
    let mut r_ov = base_valid_request("R3_OV", "I3_OV");
    r_ov.line_items = vec![LineItem {
        item_id: "SKU".to_string(),
        title: "Overflow item".to_string(),
        quantity: 2,
        unit_price_paise: u64::MAX,
    }];
    let res_ov = engine.evaluate_at(&cred, &r_ov, BASE_EVAL_TS);
    assert_eq!(res_ov.decision, Decision::Block);
    assert!(res_ov
        .reason_codes
        .contains(&ReasonCode::ArithmeticOverflow));

    // Breakdown mismatch (hidden unitemized delta)
    let mut r_mm = base_valid_request("R3_MM", "I3_MM");
    r_mm.price_breakdown.final_payable_paise = 105_000;
    let res_mm = engine.evaluate_at(&cred, &r_mm, BASE_EVAL_TS);
    assert_eq!(res_mm.decision, Decision::Block);
    assert!(res_mm
        .reason_codes
        .contains(&ReasonCode::TotalBreakdownMismatch));

    // Undisclosed fee under BlockUndisclosedFees
    let mut e_strict = build_default_engine();
    let mut m = mission_001();
    m.fee_policy = FeePolicy::BlockUndisclosedFees;
    e_strict.register_mission(m);
    let mut r_fee = base_valid_request("R3_FEE", "I3_FEE");
    r_fee.price_breakdown = PriceBreakdown {
        items_subtotal_paise: 100_000,
        tax_paise: 0,
        shipping_paise: 0,
        fees: vec![FeeEntry {
            label: "Hidden fee".to_string(),
            amount_paise: 1_000,
            disclosed_upfront: false,
        }],
        discount_paise: 0,
        final_payable_paise: 101_000,
    };
    let res_fee = e_strict.evaluate_at(&cred, &r_fee, BASE_EVAL_TS);
    assert_eq!(res_fee.decision, Decision::Block);
    assert!(res_fee
        .reason_codes
        .contains(&ReasonCode::UndisclosedFeeBlocked));
}

#[test]
fn rule_04_subdomain_homograph_and_trailing_dot() {
    let cred = agent_001_credential();

    // Trailing dot normalizes cleanly -> ALLOW.
    let mut e_dot = build_default_engine();
    let mut r_dot = base_valid_request("R4_DOT", "I4_DOT");
    r_dot.checkout_domain = "https://amazon.in.".to_string();
    assert_eq!(
        e_dot.evaluate_at(&cred, &r_dot, BASE_EVAL_TS).decision,
        Decision::Allow
    );

    // Unexpected subdomain -> BLOCK.
    let mut e_sub = build_default_engine();
    let mut r_sub = base_valid_request("R4_SUB", "I4_SUB");
    r_sub.checkout_domain = "https://promo.amazon.in".to_string();
    let res_sub = e_sub.evaluate_at(&cred, &r_sub, BASE_EVAL_TS);
    assert_eq!(res_sub.decision, Decision::Block);
    assert!(res_sub
        .reason_codes
        .contains(&ReasonCode::UnexpectedSubdomain));

    // Cyrillic IDN homograph -> BLOCK (LOOKALIKE_DOMAIN_BLOCKED).
    let mut e_idn = build_default_engine();
    let mut r_idn = base_valid_request("R4_IDN", "I4_IDN");
    r_idn.checkout_domain = "https://аmazon.in".to_string();
    let res_idn = e_idn.evaluate_at(&cred, &r_idn, BASE_EVAL_TS);
    assert_eq!(res_idn.decision, Decision::Block);
    assert!(res_idn
        .reason_codes
        .contains(&ReasonCode::LookalikeDomainBlocked));
}

#[test]
fn rule_05_unit_price_and_total_boundaries() {
    let cred = agent_001_credential();

    // Exact boundary: 2 × ₹800 = ₹1,600 -> ALLOW.
    let mut e_ok = build_default_engine();
    let mut r_ok = base_valid_request("R5_OK", "I5_OK");
    r_ok.expected_total_paise = 160_000;
    r_ok.line_items[0].unit_price_paise = 80_000;
    r_ok.price_breakdown = PriceBreakdown::simple(160_000);
    assert_eq!(
        e_ok.evaluate_at(&cred, &r_ok, BASE_EVAL_TS).decision,
        Decision::Allow
    );

    // 1 paisa over unit price cap (80_001) -> BLOCK.
    let mut e_unit = build_default_engine();
    let mut r_unit = base_valid_request("R5_U", "I5_U");
    r_unit.expected_total_paise = 80_001;
    r_unit.line_items = vec![LineItem {
        item_id: "TKT-CONCERT-STD".to_string(),
        title: "Concert Ticket Standard".to_string(),
        quantity: 1,
        unit_price_paise: 80_001,
    }];
    r_unit.price_breakdown = PriceBreakdown::simple(80_001);
    let res_unit = e_unit.evaluate_at(&cred, &r_unit, BASE_EVAL_TS);
    assert_eq!(res_unit.decision, Decision::Block);
    assert!(res_unit
        .reason_codes
        .contains(&ReasonCode::UnitPriceExceeded));
}

#[test]
fn rule_06_idempotency_key_mutation_blocked() {
    let mut engine = build_default_engine();
    let cred = agent_001_credential();
    let r1 = base_valid_request("R6_1", "SHARED_IDEM");
    assert_eq!(
        engine.evaluate_at(&cred, &r1, BASE_EVAL_TS).decision,
        Decision::Allow
    );

    // Mutate amount under same idempotency key -> BLOCK.
    let mut r2 = base_valid_request("R6_2", "SHARED_IDEM");
    r2.line_items[0].unit_price_paise = 51_000;
    r2.price_breakdown = PriceBreakdown::simple(102_000);
    let res2 = engine.evaluate_at(&cred, &r2, BASE_EVAL_TS);
    assert_eq!(res2.decision, Decision::Block);
    assert!(res2
        .reason_codes
        .contains(&ReasonCode::DuplicateKeyParameterMismatch));
}

#[test]
fn rule_07_approval_cannot_override_block_and_checks_binding() {
    let mut engine = build_default_engine();
    let human = human_user_credential();
    let cred = agent_001_credential();

    // Try using an approval on an order that violates the ₹1,600 cap -> STILL BLOCK!
    let mut req = base_valid_request("R7_BLK", "I7_BLK");
    req.expected_total_paise = 180_000;
    req.line_items[0].unit_price_paise = 90_000;
    req.price_breakdown = PriceBreakdown::simple(180_000);
    let apr = engine
        .issue_user_approval(
            &human,
            ApprovalBindingParams {
                approval_token_id: "APR_NO_OVERRIDE".to_string(),
                mission_id: MISSION_001_ID.to_string(),
                tx_id: req.tx_id.clone(),
                checkout_hash: req.checkout_hash.clone(),
                merchant_id: req.merchant_id.clone(),
                payee_id: req.payee_id.clone(),
                amount_paise: 180_000,
                currency: Currency::inr(),
                issued_at_unix_ts: BASE_EVAL_TS - 1,
                expires_at_unix_ts: BASE_EVAL_TS + 300,
            },
        )
        .unwrap();
    req.approval_token = Some(apr);
    let res = engine.evaluate_at(&cred, &req, BASE_EVAL_TS);
    assert_eq!(res.decision, Decision::Block);
    assert!(res.permit.is_none());

    // Wrong checkout hash on approval -> APPROVAL_BINDING_MISMATCH.
    let mut req2 = base_valid_request("R7_BIND", "I7_BIND");
    let apr2 = engine
        .issue_user_approval(
            &human,
            ApprovalBindingParams {
                approval_token_id: "APR_HASH_MISMATCH".to_string(),
                mission_id: MISSION_001_ID.to_string(),
                tx_id: req2.tx_id.clone(),
                checkout_hash: "DIFFERENT_HASH".to_string(),
                merchant_id: MERCHANT_AMAZON_IN.to_string(),
                payee_id: PAYEE_AMAZON_IN.to_string(),
                amount_paise: 100_000,
                currency: Currency::inr(),
                issued_at_unix_ts: BASE_EVAL_TS - 1,
                expires_at_unix_ts: BASE_EVAL_TS + 300,
            },
        )
        .unwrap();
    req2.approval_token = Some(apr2);
    let res2 = engine.evaluate_at(&cred, &req2, BASE_EVAL_TS);
    assert_eq!(res2.decision, Decision::Block);
    assert!(res2
        .reason_codes
        .contains(&ReasonCode::ApprovalBindingMismatch));
}

#[test]
fn rule_09_rust_blocks_malicious_python_returning_verified_true() {
    let agent_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    });
    let merchant_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "ccccccccccccccccccccccccccccccccccccccccccc",
        "y": "ddddddddddddddddddddddddddddddddddddddddddd"
    });
    let checkout_jwt = "hdr.payload.sig".to_string();
    let real_hash = sha256_b64url(&checkout_jwt);
    let agent_fp = canonical_ec_jwk_fingerprint(&agent_jwk).unwrap();

    // Malicious Python claims verified: true, but reports mismatched payment amount (999999 vs 100000).
    let fake_response = Ap2VerificationResponse {
        contract_version: AP2_CONTRACT_VERSION.to_string(),
        request_id: "req-mal-1".to_string(),
        tx_id: "R9_MAL".to_string(),
        verified: true,
        error_codes: vec![],
        error_detail: None,
        extracted_evidence: Some(VerifiedAp2Evidence {
            flow_mode: Ap2FlowMode::Autonomous,
            checkout_mandate_vct: "mandate.checkout.1".to_string(),
            open_checkout_mandate_vct: Some("mandate.checkout.open.1".to_string()),
            payment_mandate_vct: "mandate.payment.1".to_string(),
            open_payment_mandate_vct: Some("mandate.payment.open.1".to_string()),
            checkout_id: "chk_1".to_string(),
            computed_checkout_hash: "FORGED_HASH".to_string(),
            closed_checkout_hash: real_hash.clone(),
            payment_transaction_id: real_hash.clone(),
            open_checkout_sd_hash: Some("open_hash".to_string()),
            open_payment_conditional_tx_id: Some("open_hash".to_string()),
            bound_agent_jwk_thumbprint: Some(agent_fp),
            checkout_merchant_id: MERCHANT_AMAZON_IN.to_string(),
            checkout_merchant_name: "Amazon India".to_string(),
            checkout_merchant_website: Some("https://amazon.in".to_string()),
            payment_payee_id: PAYEE_AMAZON_IN.to_string(),
            payment_payee_name: "Amazon India".to_string(),
            payment_payee_website: Some("https://amazon.in".to_string()),
            checkout_currency: "INR".to_string(),
            payment_currency: "INR".to_string(),
            checkout_subtotal_minor: 100_000,
            checkout_total_minor: 100_000,
            checkout_totals: vec![
                VerifiedTotalEntry {
                    entry_type: "subtotal".to_string(),
                    amount_minor: 100_000,
                    display_text: None,
                },
                VerifiedTotalEntry {
                    entry_type: "total".to_string(),
                    amount_minor: 100_000,
                    display_text: None,
                },
            ],
            checkout_line_items: vec![VerifiedLineItem {
                id: "line_1".to_string(),
                sku: "TKT-CONCERT-STD".to_string(),
                title: "Concert Ticket Standard".to_string(),
                quantity: 2,
                unit_price_minor: 50_000,
            }],
            payment_amount_minor: 999_999,
            open_payment_max_amount_minor: Some(1_000_000),
            open_payment_currency: Some("INR".to_string()),
            min_exp_unix_ts: Some(BASE_EVAL_TS + 300),
            max_iat_unix_ts: Some(BASE_EVAL_TS - 10),
            closed_payment_leaf_hash: "leaf".to_string(),
            receipt_verified: None,
            receipt_reference: None,
        }),
    };

    let mut engine = build_default_engine().with_ap2_verifier(Box::new(StaticAp2Verifier {
        outcome: Ok(fake_response),
    }));
    engine
        .agents
        .register_agent("AGENT_001", TEST_AGENT_001_SECRET, Some(agent_jwk.clone()));

    let mut req = base_valid_request("R9_MAL", "I9_MAL");
    req.checkout_hash = real_hash;
    req.ap2_bundle = Some(Ap2VerificationRequest {
        contract_version: AP2_CONTRACT_VERSION.to_string(),
        request_id: "req-mal-1".to_string(),
        tx_id: "R9_MAL".to_string(),
        evaluation_unix_ts: BASE_EVAL_TS,
        flow_mode: Ap2FlowMode::Autonomous,
        expected_audience_checkout: Some("aud".to_string()),
        expected_nonce_checkout: Some("n1".to_string()),
        expected_audience_payment: Some("aud2".to_string()),
        expected_nonce_payment: Some("n2".to_string()),
        trusted_keys: TrustedKeysPayload {
            user_issuer_public_jwk: merchant_jwk.clone(),
            expected_agent_public_jwk: Some(agent_jwk),
            merchant_public_jwk: Some(merchant_jwk),
            receipt_issuer_public_jwk: None,
        },
        artifacts: Ap2ArtifactsPayload {
            checkout_mandate_token: "tok1".to_string(),
            payment_mandate_token: "tok2".to_string(),
            checkout_jwt,
            receipt_jwt: None,
            is_payment_receipt: true,
        },
    });

    let res = engine.evaluate_at(&agent_001_credential(), &req, BASE_EVAL_TS);
    assert_eq!(res.decision, Decision::Block);
    assert_eq!(res.ap2_verified, Some(false));
    assert!(res
        .reason_codes
        .contains(&ReasonCode::AgentClaimMismatchWithVerifiedEvidence));
    assert!(res.permit.is_none());
}

#[test]
fn rule_10_risk_clear_never_overrides_block_and_error_fails_closed() {
    let cred = agent_001_credential();

    // External CLEAR must NOT override a core BLOCK (currency mismatch).
    let mut e_clear = build_default_engine().with_risk_evaluator(Box::new(StaticRiskEvaluator {
        outcome: Ok(RiskVerdict::Clear),
    }));
    let mut r_blk = base_valid_request("R10_CLR", "I10_CLR");
    r_blk.currency = Currency::usd();
    let res_blk = e_clear.evaluate_at(&cred, &r_blk, BASE_EVAL_TS);
    assert_eq!(res_blk.decision, Decision::Block);

    // External Err fails closed to BLOCK.
    let mut e_err = build_default_engine().with_risk_evaluator(Box::new(StaticRiskEvaluator {
        outcome: Err("risk service offline".to_string()),
    }));
    let res_err = e_err.evaluate_at(
        &cred,
        &base_valid_request("R10_ERR", "I10_ERR"),
        BASE_EVAL_TS,
    );
    assert_eq!(res_err.decision, Decision::Block);
    assert!(res_err
        .reason_codes
        .contains(&ReasonCode::RiskEvaluationFailed));

    // Agent role rejected when revoking mission.
    let agent_as_human = payguard_core::auth::HumanUserCredential {
        role: PrincipalRole::Agent,
        user_id: "USER_001".to_string(),
        secret_token: "nope".to_string(),
    };
    assert_eq!(
        e_err.revoke_mission(&agent_as_human, MISSION_001_ID),
        Err(ReasonCode::UnauthorizedApprover)
    );
}

// ── Security Correction Milestone Regression Tests ────────────────────────────

struct StubSyntheticAp2 {
    agent_jwk: serde_json::Value,
    merchant_jwk: serde_json::Value,
    checkout_jwt: String,
    payment_token: String,
    amount_minor: u64,
    mandate_exp_ts: i64,
    override_leaf_hash: Option<String>,
}

impl StubSyntheticAp2 {
    fn build_request(
        &self,
        tx_id: &str,
        idem_key: &str,
        req_ts: Option<i64>,
    ) -> AuthorizationRequest {
        let mut req = base_valid_request(tx_id, idem_key);
        req.expected_total_paise = 100_000;
        req.line_items[0].unit_price_paise = self.amount_minor / 2;
        req.price_breakdown = PriceBreakdown::simple(self.amount_minor);
        req.checkout_hash = sha256_b64url(&self.checkout_jwt);
        req.evaluation_unix_ts = req_ts;
        req.ap2_bundle = Some(Ap2VerificationRequest {
            contract_version: AP2_CONTRACT_VERSION.to_string(),
            request_id: format!("req_{tx_id}"),
            tx_id: tx_id.to_string(),
            evaluation_unix_ts: req_ts.unwrap_or(BASE_EVAL_TS),
            flow_mode: Ap2FlowMode::Autonomous,
            expected_audience_checkout: Some("aud-chk".to_string()),
            expected_nonce_checkout: Some("nonce-chk".to_string()),
            expected_audience_payment: Some("aud-pay".to_string()),
            expected_nonce_payment: Some("nonce-pay".to_string()),
            trusted_keys: TrustedKeysPayload {
                user_issuer_public_jwk: self.merchant_jwk.clone(),
                expected_agent_public_jwk: Some(self.agent_jwk.clone()),
                merchant_public_jwk: Some(self.merchant_jwk.clone()),
                receipt_issuer_public_jwk: None,
            },
            artifacts: Ap2ArtifactsPayload {
                checkout_mandate_token: "open_chk~~closed_chk~".to_string(),
                payment_mandate_token: self.payment_token.clone(),
                checkout_jwt: self.checkout_jwt.clone(),
                receipt_jwt: None,
                is_payment_receipt: true,
            },
        });
        req
    }
}

#[derive(Clone)]
struct DynamicStubVerifier {
    agent_fp: String,
    mandate_exp_ts: i64,
    amount_minor: u64,
    override_leaf_hash: Option<String>,
    observed_eval_ts: std::sync::Arc<std::sync::Mutex<Vec<i64>>>,
}

impl Ap2Verifier for DynamicStubVerifier {
    fn verify(&self, req: &Ap2VerificationRequest) -> Result<Ap2VerificationResponse, String> {
        self.observed_eval_ts
            .lock()
            .unwrap()
            .push(req.evaluation_unix_ts);
        let chk_hash = sha256_b64url(&req.artifacts.checkout_jwt);
        let leaf_hash = self.override_leaf_hash.clone().unwrap_or_else(|| {
            compute_closed_mandate_leaf_hash(&req.artifacts.payment_mandate_token)
        });
        Ok(Ap2VerificationResponse {
            contract_version: AP2_CONTRACT_VERSION.to_string(),
            request_id: req.request_id.clone(),
            tx_id: req.tx_id.clone(),
            verified: true,
            error_codes: vec![],
            error_detail: None,
            extracted_evidence: Some(VerifiedAp2Evidence {
                flow_mode: Ap2FlowMode::Autonomous,
                checkout_mandate_vct: "mandate.checkout.1".to_string(),
                open_checkout_mandate_vct: Some("mandate.checkout.open.1".to_string()),
                payment_mandate_vct: "mandate.payment.1".to_string(),
                open_payment_mandate_vct: Some("mandate.payment.open.1".to_string()),
                checkout_id: "chk_stub".to_string(),
                computed_checkout_hash: chk_hash.clone(),
                closed_checkout_hash: chk_hash.clone(),
                payment_transaction_id: chk_hash,
                open_checkout_sd_hash: Some("open_sd".to_string()),
                open_payment_conditional_tx_id: Some("open_sd".to_string()),
                bound_agent_jwk_thumbprint: Some(self.agent_fp.clone()),
                checkout_merchant_id: MERCHANT_AMAZON_IN.to_string(),
                checkout_merchant_name: "Amazon India".to_string(),
                checkout_merchant_website: Some("https://amazon.in".to_string()),
                payment_payee_id: PAYEE_AMAZON_IN.to_string(),
                payment_payee_name: "Amazon India".to_string(),
                payment_payee_website: Some("https://amazon.in".to_string()),
                checkout_currency: "INR".to_string(),
                payment_currency: "INR".to_string(),
                checkout_subtotal_minor: self.amount_minor,
                checkout_total_minor: self.amount_minor,
                checkout_totals: vec![
                    VerifiedTotalEntry {
                        entry_type: "subtotal".to_string(),
                        amount_minor: self.amount_minor as i64,
                        display_text: None,
                    },
                    VerifiedTotalEntry {
                        entry_type: "total".to_string(),
                        amount_minor: self.amount_minor as i64,
                        display_text: None,
                    },
                ],
                checkout_line_items: vec![VerifiedLineItem {
                    id: "line_1".to_string(),
                    sku: "TKT-CONCERT-STD".to_string(),
                    title: "Concert Ticket Standard".to_string(),
                    quantity: 2,
                    unit_price_minor: self.amount_minor / 2,
                }],
                payment_amount_minor: self.amount_minor,
                open_payment_max_amount_minor: Some(160_000),
                open_payment_currency: Some("INR".to_string()),
                min_exp_unix_ts: Some(self.mandate_exp_ts),
                max_iat_unix_ts: Some(BASE_EVAL_TS - 60),
                closed_payment_leaf_hash: leaf_hash,
                receipt_verified: None,
                receipt_reference: None,
            }),
        })
    }
}

fn stub_fixture(payment_token: &str, amount_minor: u64, mandate_exp_ts: i64) -> StubSyntheticAp2 {
    StubSyntheticAp2 {
        agent_jwk: serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }),
        merchant_jwk: serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "ccccccccccccccccccccccccccccccccccccccccccc",
            "y": "ddddddddddddddddddddddddddddddddddddddddddd"
        }),
        checkout_jwt: "hdr.payload.sig".to_string(),
        payment_token: payment_token.to_string(),
        amount_minor,
        mandate_exp_ts,
        override_leaf_hash: None,
    }
}

fn engine_with_stub(
    stub: &StubSyntheticAp2,
) -> (
    payguard_core::AuthorizationEngine,
    std::sync::Arc<std::sync::Mutex<Vec<i64>>>,
) {
    let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let agent_fp = canonical_ec_jwk_fingerprint(&stub.agent_jwk).unwrap();
    let verifier = DynamicStubVerifier {
        agent_fp,
        mandate_exp_ts: stub.mandate_exp_ts,
        amount_minor: stub.amount_minor,
        override_leaf_hash: stub.override_leaf_hash.clone(),
        observed_eval_ts: observed.clone(),
    };
    let mut engine = build_default_engine().with_ap2_verifier(Box::new(verifier));
    engine.agents.register_agent(
        "AGENT_001",
        TEST_AGENT_001_SECRET,
        Some(stub.agent_jwk.clone()),
    );
    if let Some(mut merchant) = engine.merchants.get(MERCHANT_AMAZON_IN).cloned() {
        merchant.public_jwk = Some(stub.merchant_jwk.clone());
        engine.merchants.insert(merchant);
    }
    (engine, observed)
}

#[test]
fn regression_capture_rejects_all_non_authorized_states() {
    let cred = agent_001_credential();
    let human = human_user_credential();

    // 1. Issued -> CaptureWithoutAuthorization
    let mut e_issued = build_default_engine();
    let p_issued = e_issued
        .evaluate_at(
            &cred,
            &base_valid_request("CAP_I", "ID_CAP_I"),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    assert_eq!(
        e_issued.get_permit_state(&p_issued.permit_id),
        Some(PermitState::Issued)
    );
    assert_eq!(
        e_issued.capture_payment(Some(&p_issued), BASE_EVAL_TS + 1),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::CaptureWithoutAuthorization,
        }
    );

    // 2. ProviderDeclined -> CaptureWithoutAuthorization
    let mut e_dec = build_default_engine();
    let p_dec = e_dec
        .evaluate_at(
            &cred,
            &base_valid_request("CAP_D", "ID_CAP_D"),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    let mut prov_dec =
        SimulatedPaymentProvider::new(SimulatedProviderMode::DeclineInsufficientFunds);
    let _ = e_dec.dispatch_to_provider(&p_dec, BASE_EVAL_TS + 1, &mut prov_dec);
    assert_eq!(
        e_dec.get_permit_state(&p_dec.permit_id),
        Some(PermitState::ProviderDeclined)
    );
    assert_eq!(
        e_dec.capture_payment(Some(&p_dec), BASE_EVAL_TS + 2),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::CaptureWithoutAuthorization,
        }
    );

    // 3. UnknownInDoubt -> CaptureWithoutAuthorization
    let mut e_unk = build_default_engine();
    let p_unk = e_unk
        .evaluate_at(
            &cred,
            &base_valid_request("CAP_U", "ID_CAP_U"),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    let mut prov_unk = SimulatedPaymentProvider::new(SimulatedProviderMode::Timeout);
    let _ = e_unk.dispatch_to_provider(&p_unk, BASE_EVAL_TS + 1, &mut prov_unk);
    assert_eq!(
        e_unk.get_permit_state(&p_unk.permit_id),
        Some(PermitState::UnknownInDoubt)
    );
    assert_eq!(
        e_unk.capture_payment(Some(&p_unk), BASE_EVAL_TS + 2),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::CaptureWithoutAuthorization,
        }
    );

    // 4. AbortedOnRevocation -> CaptureWithoutAuthorization
    let mut e_rev = build_default_engine();
    let p_rev = e_rev
        .evaluate_at(
            &cred,
            &base_valid_request("CAP_R", "ID_CAP_R"),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    e_rev.revoke_mission(&human, MISSION_001_ID).unwrap();
    let mut prov_ok = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let _ = e_rev.dispatch_to_provider(&p_rev, BASE_EVAL_TS + 1, &mut prov_ok);
    assert_eq!(
        e_rev.get_permit_state(&p_rev.permit_id),
        Some(PermitState::AbortedOnRevocation)
    );
    assert_eq!(
        e_rev.capture_payment(Some(&p_rev), BASE_EVAL_TS + 2),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::CaptureWithoutAuthorization,
        }
    );

    // 5. Expired -> PermitExpired (even after provider authorization)
    let mut e_exp = build_default_engine();
    let p_exp = e_exp
        .evaluate_at(
            &cred,
            &base_valid_request("CAP_E", "ID_CAP_E"),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    let mut prov_exp = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let _ = e_exp.dispatch_to_provider(&p_exp, BASE_EVAL_TS + 1, &mut prov_exp);
    assert_eq!(
        e_exp.capture_payment(Some(&p_exp), p_exp.expires_at_unix_ts + 1),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::PermitExpired,
        }
    );
    assert_eq!(
        e_exp.get_permit_state(&p_exp.permit_id),
        Some(PermitState::Expired)
    );
    assert_eq!(
        e_exp.capture_payment(Some(&p_exp), BASE_EVAL_TS + 2),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::PermitExpired,
        }
    );
}

#[test]
fn regression_ap2_mandate_single_use_and_ask_user_not_consumed() {
    let cred = agent_001_credential();
    let human = human_user_credential();

    // Part A: ALLOW consumes mandate; exact idempotent retry succeeds; new tx_id/key BLOCKs.
    let stub = stub_fixture("open_p~~leaf_jwt_1.p.s~d1~", 100_000, BASE_EVAL_TS + 3600);
    let leaf_hash = compute_closed_mandate_leaf_hash(&stub.payment_token);
    let (mut engine, _) = engine_with_stub(&stub);
    let req1 = stub.build_request("AP2_SU_1", "ID_AP2_SU_1", Some(BASE_EVAL_TS));
    let res1 = engine.evaluate_at(&cred, &req1, BASE_EVAL_TS);
    assert_eq!(res1.decision, Decision::Allow);
    assert!(engine.is_ap2_mandate_consumed(&leaf_hash));

    // Exact idempotent retry returns original result and permit.
    let retry = engine.evaluate_at(&cred, &req1, BASE_EVAL_TS);
    assert_eq!(retry.decision, Decision::Allow);
    assert!(retry.is_idempotent_replay);
    assert_eq!(
        retry.permit.as_ref().map(|p| &p.permit_id),
        res1.permit.as_ref().map(|p| &p.permit_id)
    );

    // Same mandate with different tx_id and different idempotency key -> BLOCK.
    let req2 = stub.build_request("AP2_SU_2", "ID_AP2_SU_2", Some(BASE_EVAL_TS));
    let res2 = engine.evaluate_at(&cred, &req2, BASE_EVAL_TS);
    assert_eq!(res2.decision, Decision::Block);
    assert!(res2
        .reason_codes
        .contains(&ReasonCode::Ap2MandateAlreadyConsumed));
    assert!(res2.permit.is_none());

    // Even after provider decline, timeout, or expiry, consumed mandate stays un-reusable.
    let mut prov_dec =
        SimulatedPaymentProvider::new(SimulatedProviderMode::DeclineInsufficientFunds);
    let _ = engine.dispatch_to_provider(
        res1.permit.as_ref().unwrap(),
        BASE_EVAL_TS + 1,
        &mut prov_dec,
    );
    let req3 = stub.build_request("AP2_SU_3", "ID_AP2_SU_3", Some(BASE_EVAL_TS));
    let res3 = engine.evaluate_at(&cred, &req3, BASE_EVAL_TS + 2);
    assert_eq!(res3.decision, Decision::Block);
    assert!(res3
        .reason_codes
        .contains(&ReasonCode::Ap2MandateAlreadyConsumed));

    // Part B: Timeout & expiry also leave mandate consumed.
    let stub_to = stub_fixture("open_p~~leaf_timeout.p.s~d1~", 100_000, BASE_EVAL_TS + 3600);
    let (mut e_to, _) = engine_with_stub(&stub_to);
    let p_to = e_to
        .evaluate_at(
            &cred,
            &stub_to.build_request("AP2_TO_1", "ID_AP2_TO_1", Some(BASE_EVAL_TS)),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    let mut prov_to = SimulatedPaymentProvider::new(SimulatedProviderMode::Timeout);
    let _ = e_to.dispatch_to_provider(&p_to, BASE_EVAL_TS + 1, &mut prov_to);
    let res_to_reuse = e_to.evaluate_at(
        &cred,
        &stub_to.build_request("AP2_TO_2", "ID_AP2_TO_2", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS + 2,
    );
    assert_eq!(res_to_reuse.decision, Decision::Block);
    assert!(res_to_reuse
        .reason_codes
        .contains(&ReasonCode::Ap2MandateAlreadyConsumed));

    let stub_ex = stub_fixture("open_p~~leaf_expiry.p.s~d1~", 100_000, BASE_EVAL_TS + 3600);
    let (mut e_ex, _) = engine_with_stub(&stub_ex);
    let p_ex = e_ex
        .evaluate_at(
            &cred,
            &stub_ex.build_request("AP2_EX_1", "ID_AP2_EX_1", Some(BASE_EVAL_TS)),
            BASE_EVAL_TS,
        )
        .permit
        .unwrap();
    let mut prov_ok = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let _ = e_ex.dispatch_to_provider(&p_ex, p_ex.expires_at_unix_ts + 1, &mut prov_ok);
    let res_ex_reuse = e_ex.evaluate_at(
        &cred,
        &stub_ex.build_request("AP2_EX_2", "ID_AP2_EX_2", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS + 400,
    );
    assert_eq!(res_ex_reuse.decision, Decision::Block);
    assert!(res_ex_reuse
        .reason_codes
        .contains(&ReasonCode::Ap2MandateAlreadyConsumed));

    // Part C: ASK_USER (4% drift) must NOT consume mandate; approval then consumes it.
    let stub_ask = stub_fixture("open_p~~leaf_ask.p.s~d1~", 104_000, BASE_EVAL_TS + 3600);
    let ask_leaf = compute_closed_mandate_leaf_hash(&stub_ask.payment_token);
    let (mut e_ask, _) = engine_with_stub(&stub_ask);
    let req_ask = stub_ask.build_request("AP2_ASK_1", "ID_AP2_ASK_1", Some(BASE_EVAL_TS));
    let res_ask = e_ask.evaluate_at(&cred, &req_ask, BASE_EVAL_TS);
    assert_eq!(res_ask.decision, Decision::AskUser);
    assert!(!e_ask.is_ap2_mandate_consumed(&ask_leaf));

    let apr = e_ask
        .issue_user_approval(
            &human,
            ApprovalBindingParams {
                approval_token_id: "APR_AP2_ASK".to_string(),
                mission_id: MISSION_001_ID.to_string(),
                tx_id: "AP2_ASK_1".to_string(),
                checkout_hash: req_ask.checkout_hash.clone(),
                merchant_id: MERCHANT_AMAZON_IN.to_string(),
                payee_id: PAYEE_AMAZON_IN.to_string(),
                amount_paise: 104_000,
                currency: Currency::inr(),
                issued_at_unix_ts: BASE_EVAL_TS - 1,
                expires_at_unix_ts: BASE_EVAL_TS + 300,
            },
        )
        .unwrap();
    let mut req_approved = stub_ask.build_request("AP2_ASK_1", "ID_AP2_ASK_2", Some(BASE_EVAL_TS));
    req_approved.approval_token = Some(apr);
    let res_approved = e_ask.evaluate_at(&cred, &req_approved, BASE_EVAL_TS);
    assert_eq!(res_approved.decision, Decision::Allow);
    assert!(e_ask.is_ap2_mandate_consumed(&ask_leaf));

    // Part D: Spoofed closed_payment_leaf_hash from malicious Python is blocked natively.
    let mut stub_spoof = stub_fixture("open_p~~leaf_real.p.s~d1~", 100_000, BASE_EVAL_TS + 3600);
    stub_spoof.override_leaf_hash = Some("SPOOFED_LEAF_HASH".to_string());
    let (mut e_spoof, _) = engine_with_stub(&stub_spoof);
    let res_spoof = e_spoof.evaluate_at(
        &cred,
        &stub_spoof.build_request("AP2_SPF", "ID_AP2_SPF", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS,
    );
    assert_eq!(res_spoof.decision, Decision::Block);
    assert!(res_spoof
        .reason_codes
        .contains(&ReasonCode::AgentClaimMismatchWithVerifiedEvidence));
}

#[test]
fn regression_idempotency_fingerprint_covers_all_material_fields() {
    let cred = agent_001_credential();
    let stub = stub_fixture("open_p~~leaf_fp_1.p.s~d1~", 100_000, BASE_EVAL_TS + 3600);
    let (mut engine, _) = engine_with_stub(&stub);
    let base = stub.build_request("FP_TX_1", "FP_SHARED_KEY", Some(BASE_EVAL_TS));
    let first = engine.evaluate_at(&cred, &base, BASE_EVAL_TS);
    assert_eq!(first.decision, Decision::Allow);

    // Exact retry -> replay.
    let exact = engine.evaluate_at(&cred, &base, BASE_EVAL_TS);
    assert!(exact.is_idempotent_replay);
    assert_eq!(
        exact.permit.as_ref().map(|p| &p.permit_id),
        first.permit.as_ref().map(|p| &p.permit_id)
    );

    // Changed tx_id -> mismatch.
    let mut diff_tx = base.clone();
    diff_tx.tx_id = "FP_TX_2".to_string();
    assert!(engine
        .evaluate_at(&cred, &diff_tx, BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::DuplicateKeyParameterMismatch));

    // Changed evaluation_unix_ts -> mismatch.
    let mut diff_ts = base.clone();
    diff_ts.evaluation_unix_ts = Some(BASE_EVAL_TS + 1);
    assert!(engine
        .evaluate_at(&cred, &diff_ts, BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::DuplicateKeyParameterMismatch));

    // Changed approval_token -> mismatch.
    let mut diff_apr = base.clone();
    diff_apr.approval_token = Some("APR_OTHER".to_string());
    assert!(engine
        .evaluate_at(&cred, &diff_apr, BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::DuplicateKeyParameterMismatch));

    // Changed AP2 artifacts -> mismatch.
    let mut diff_ap2 = base.clone();
    diff_ap2
        .ap2_bundle
        .as_mut()
        .unwrap()
        .artifacts
        .payment_mandate_token = "open_p~~leaf_fp_2.p.s~d1~".to_string();
    assert!(engine
        .evaluate_at(&cred, &diff_ap2, BASE_EVAL_TS)
        .reason_codes
        .contains(&ReasonCode::DuplicateKeyParameterMismatch));
}

#[test]
fn regression_forged_timestamps_cannot_bypass_mission_or_ap2_expiry() {
    let cred = agent_001_credential();

    // Forged in-window request timestamp cannot bypass expired Mission.
    let mut e_m = build_default_engine();
    let mut r_m = base_valid_request("TS_EXP", "ID_TS_EXP");
    r_m.evaluation_unix_ts = Some(BASE_EVAL_TS);
    let res_m = e_m.evaluate_at(&cred, &r_m, MISSION_VALID_UNTIL_TS + 10);
    assert_eq!(res_m.decision, Decision::Block);
    assert!(res_m.reason_codes.contains(&ReasonCode::MissionExpired));

    // Forged future request timestamp cannot bypass Mission valid_from.
    let mut r_early = base_valid_request("TS_EARLY", "ID_TS_EARLY");
    r_early.evaluation_unix_ts = Some(BASE_EVAL_TS);
    let res_early = e_m.evaluate_at(&cred, &r_early, MISSION_VALID_FROM_TS - 10);
    assert_eq!(res_early.decision, Decision::Block);
    assert!(res_early
        .reason_codes
        .contains(&ReasonCode::MissionNotYetValid));

    // Forged past timestamp in both request and ap2_bundle is overwritten with trusted_now.
    let mandate_exp = BASE_EVAL_TS + 60;
    let stub = stub_fixture("open_p~~leaf_ts.p.s~d1~", 100_000, mandate_exp);
    let (mut e_ap2, observed_ts) = engine_with_stub(&stub);
    let req_ap2 = stub.build_request("TS_AP2", "ID_TS_AP2", Some(BASE_EVAL_TS));
    let trusted_after_expiry = BASE_EVAL_TS + 120;
    let res_ap2 = e_ap2.evaluate_at(&cred, &req_ap2, trusted_after_expiry);
    assert_eq!(res_ap2.decision, Decision::Block);
    assert!(res_ap2
        .reason_codes
        .contains(&ReasonCode::Ap2VerificationFailed));
    assert_eq!(*observed_ts.lock().unwrap(), vec![trusted_after_expiry]);
}

#[test]
fn regression_permit_expiry_capped_by_ap2_and_mission_validity() {
    let cred = agent_001_credential();

    // Case 1: AP2 mandate expires in 60s (< Mission TTL 300s and < Mission valid_until).
    let ap2_exp = BASE_EVAL_TS + 60;
    let stub = stub_fixture("open_p~~leaf_cap_1.p.s~d1~", 100_000, ap2_exp);
    let (mut engine, _) = engine_with_stub(&stub);
    let req = stub.build_request("EXP_CAP_AP2", "ID_EXP_CAP_AP2", Some(BASE_EVAL_TS));
    let permit = engine
        .evaluate_at(&cred, &req, BASE_EVAL_TS)
        .permit
        .expect("should allow");
    assert_eq!(permit.issued_at_unix_ts, BASE_EVAL_TS);
    assert_eq!(permit.expires_at_unix_ts, ap2_exp);

    let mut prov = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    assert_eq!(
        engine.dispatch_to_provider(&permit, ap2_exp + 1, &mut prov),
        ExecutionResult::Blocked {
            reason_code: ReasonCode::PermitExpired,
        }
    );

    // Case 2: Mission valid_until ends in 120s (< Mission TTL 300s).
    let mut e_m = build_default_engine();
    let mut m = mission_001();
    m.valid_until_unix_ts = BASE_EVAL_TS + 120;
    e_m.register_mission(m);
    let p_m = e_m
        .evaluate_at(
            &cred,
            &base_valid_request("EXP_CAP_M", "ID_EXP_CAP_M"),
            BASE_EVAL_TS,
        )
        .permit
        .expect("should allow");
    assert_eq!(p_m.expires_at_unix_ts, BASE_EVAL_TS + 120);

    // Case 3: Invalid permit_ttl_secs <= 0 and i64::MAX overflow fail closed.
    let mut e_bad = build_default_engine();
    let mut m_bad = mission_001();
    m_bad.permit_ttl_secs = 0;
    e_bad.register_mission(m_bad);
    let r_bad = e_bad.evaluate_at(
        &cred,
        &base_valid_request("EXP_BAD_TTL", "ID_EXP_BAD_TTL"),
        BASE_EVAL_TS,
    );
    assert_eq!(r_bad.decision, Decision::Block);
    assert!(r_bad
        .reason_codes
        .contains(&ReasonCode::InvalidTrustedClock));
    assert!(r_bad.permit.is_none());

    let mut e_ov = build_default_engine();
    let mut m_ov = mission_001();
    m_ov.valid_until_unix_ts = i64::MAX;
    e_ov.register_mission(m_ov);
    let r_ov = e_ov.evaluate_at(&cred, &base_valid_request("EXP_OV", "ID_EXP_OV"), i64::MAX);
    assert_eq!(r_ov.decision, Decision::Block);
    assert!(r_ov.reason_codes.contains(&ReasonCode::ArithmeticOverflow));
    assert!(r_ov.permit.is_none());
}

#[test]
fn regression_sent_to_provider_blocks_resend_after_interruption() {
    let cred = agent_001_credential();
    let mut engine = build_default_engine();
    let req = base_valid_request("SENT_PANIC_1", "ID_SENT_PANIC_1");
    let permit = engine
        .evaluate_at(&cred, &req, BASE_EVAL_TS)
        .permit
        .expect("policy should issue permit");
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::Issued)
    );

    let mut provider = SimulatedPaymentProvider::new(SimulatedProviderMode::PanicAfterReceiving);
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.dispatch_to_provider(&permit, BASE_EVAL_TS + 1, &mut provider)
    }));
    assert!(panic_res.is_err(), "expected simulated post-receive panic");
    assert_eq!(provider.calls_received, 1);
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::SentToProvider)
    );

    // Subsequent dispatch attempt must be blocked without invoking the provider again.
    let retry_dispatch = engine.dispatch_to_provider(&permit, BASE_EVAL_TS + 2, &mut provider);
    assert_eq!(
        retry_dispatch,
        ExecutionResult::Blocked {
            reason_code: ReasonCode::BlindRetryProhibitedOnUnknownState,
        }
    );
    assert_eq!(provider.calls_received, 1);

    // Capture must reject SentToProvider and leave state unchanged.
    let capture_res = engine.capture_payment(Some(&permit), BASE_EVAL_TS + 2);
    assert_eq!(
        capture_res,
        ExecutionResult::Blocked {
            reason_code: ReasonCode::CaptureWithoutAuthorization,
        }
    );
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::SentToProvider)
    );

    // Identical idempotent re-evaluation must also refuse blind retry.
    let retry_eval = engine.evaluate_at(&cred, &req, BASE_EVAL_TS + 2);
    assert_eq!(retry_eval.decision, Decision::Block);
    assert!(retry_eval
        .reason_codes
        .contains(&ReasonCode::BlindRetryProhibitedOnUnknownState));
    assert!(retry_eval.permit.is_none());
}

#[test]
fn regression_ap2_expiry_boundary_exclusive_and_non_zero_permit() {
    let cred = agent_001_credential();

    // Case 1: AP2 exp == trusted_now -> expired (exclusive per RFC 7519), BLOCK & no permit.
    let stub_eq = stub_fixture("open_p~~leaf_exp_eq.p.s~d1~", 100_000, BASE_EVAL_TS);
    let (mut e_eq, _) = engine_with_stub(&stub_eq);
    let res_eq = e_eq.evaluate_at(
        &cred,
        &stub_eq.build_request("AP2_EXP_EQ", "ID_AP2_EXP_EQ", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS,
    );
    assert_eq!(res_eq.decision, Decision::Block);
    assert_eq!(res_eq.ap2_verified, Some(false));
    assert!(res_eq
        .reason_codes
        .contains(&ReasonCode::Ap2VerificationFailed));
    assert!(res_eq.permit.is_none());

    // Case 2: AP2 exp == trusted_now - 1 (1s in the past) -> BLOCK & no permit.
    let stub_past = stub_fixture("open_p~~leaf_exp_past.p.s~d1~", 100_000, BASE_EVAL_TS - 1);
    let (mut e_past, _) = engine_with_stub(&stub_past);
    let res_past = e_past.evaluate_at(
        &cred,
        &stub_past.build_request("AP2_EXP_PAST", "ID_AP2_EXP_PAST", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS,
    );
    assert_eq!(res_past.decision, Decision::Block);
    assert_eq!(res_past.ap2_verified, Some(false));
    assert!(res_past
        .reason_codes
        .contains(&ReasonCode::Ap2VerificationFailed));
    assert!(res_past.permit.is_none());

    // Case 3: AP2 exp == trusted_now + 1 (1s in the future) -> ALLOW with non-zero permit lifetime.
    let stub_fut = stub_fixture("open_p~~leaf_exp_fut.p.s~d1~", 100_000, BASE_EVAL_TS + 1);
    let (mut e_fut, _) = engine_with_stub(&stub_fut);
    let res_fut = e_fut.evaluate_at(
        &cred,
        &stub_fut.build_request("AP2_EXP_FUT", "ID_AP2_EXP_FUT", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS,
    );
    assert_eq!(res_fut.decision, Decision::Allow);
    assert_eq!(res_fut.ap2_verified, Some(true));
    let permit = res_fut.permit.expect("should issue 1-second permit");
    assert_eq!(permit.issued_at_unix_ts, BASE_EVAL_TS);
    assert_eq!(permit.expires_at_unix_ts, BASE_EVAL_TS + 1);
    assert!(permit.expires_at_unix_ts > BASE_EVAL_TS);
}

#[test]
fn regression_permit_expiry_dispatch_at_exact_expiry_blocked() {
    let cred = agent_001_credential();
    let mut engine = build_default_engine();
    let req = base_valid_request("PM_DISP_EQ", "ID_PM_DISP_EQ");
    let permit = engine
        .evaluate_at(&cred, &req, BASE_EVAL_TS)
        .permit
        .expect("should issue valid permit");

    let mut provider = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let exec = engine.dispatch_to_provider(&permit, permit.expires_at_unix_ts, &mut provider);
    assert_eq!(
        exec,
        ExecutionResult::Blocked {
            reason_code: ReasonCode::PermitExpired,
        }
    );
    assert_eq!(provider.calls_received, 0);
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::Expired)
    );
}

#[test]
fn regression_permit_expiry_capture_at_exact_expiry_blocked_and_releases_reservation() {
    let cred = agent_001_credential();
    let mut engine = build_default_engine();
    let req = base_valid_request("PM_CAP_EQ", "ID_PM_CAP_EQ");
    let permit = engine
        .evaluate_at(&cred, &req, BASE_EVAL_TS)
        .permit
        .expect("should issue valid permit");

    let mut provider = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let disp = engine.dispatch_to_provider(&permit, BASE_EVAL_TS + 1, &mut provider);
    assert!(matches!(disp, ExecutionResult::ProviderAuthorized { .. }));

    let cap = engine.capture_payment(Some(&permit), permit.expires_at_unix_ts);
    assert_eq!(
        cap,
        ExecutionResult::Blocked {
            reason_code: ReasonCode::PermitExpired,
        }
    );
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::Expired)
    );
    let ledger = engine.get_spend_ledger(MISSION_001_ID);
    assert_eq!(ledger.currently_reserved_paise, 0);
    assert_eq!(ledger.reserved_quantity, 0);
}

#[test]
fn regression_permit_expiry_one_second_before_expiry_succeeds() {
    let cred = agent_001_credential();
    let mut engine = build_default_engine();
    let req = base_valid_request("PM_BEFORE_EXP", "ID_PM_BEFORE_EXP");
    let permit = engine
        .evaluate_at(&cred, &req, BASE_EVAL_TS)
        .permit
        .expect("should issue valid permit");

    let one_sec_before = permit.expires_at_unix_ts - 1;
    let mut provider = SimulatedPaymentProvider::new(SimulatedProviderMode::Approve);
    let disp = engine.dispatch_to_provider(&permit, one_sec_before, &mut provider);
    assert!(matches!(disp, ExecutionResult::ProviderAuthorized { .. }));
    assert_eq!(provider.calls_received, 1);

    let cap = engine.capture_payment(Some(&permit), one_sec_before);
    assert_eq!(
        cap,
        ExecutionResult::Captured {
            permit_id: permit.permit_id.clone(),
            amount_paise: permit.authorized_amount_paise,
        }
    );
    assert_eq!(
        engine.get_permit_state(&permit.permit_id),
        Some(PermitState::Captured)
    );
}

#[test]
fn regression_ap2_merchant_trust_anchor_fail_closed_and_loader() {
    let cred = agent_001_credential();

    // Case 1: Missing merchant.public_jwk in trusted registry MUST fail closed (BLOCK).
    let stub_missing = stub_fixture("open_p~~leaf_m_miss.p.s~d1~", 100_000, BASE_EVAL_TS + 600);
    let (mut e_missing, _) = engine_with_stub(&stub_missing);
    if let Some(mut m) = e_missing.merchants.get(MERCHANT_AMAZON_IN).cloned() {
        m.public_jwk = None;
        e_missing.merchants.insert(m);
    }
    let res_missing = e_missing.evaluate_at(
        &cred,
        &stub_missing.build_request("AP2_M_MISS", "ID_AP2_M_MISS", Some(BASE_EVAL_TS)),
        BASE_EVAL_TS,
    );
    assert_eq!(res_missing.decision, Decision::Block);
    assert_eq!(res_missing.ap2_verified, Some(false));
    assert!(res_missing
        .reason_codes
        .contains(&ReasonCode::Ap2VerificationFailed));
    assert!(res_missing.permit.is_none());

    // Case 2: Substituted merchant public key in incoming bundle MUST fail closed (BLOCK).
    let stub_sub = stub_fixture("open_p~~leaf_m_sub.p.s~d1~", 100_000, BASE_EVAL_TS + 600);
    let (mut e_sub, _) = engine_with_stub(&stub_sub);
    let mut req_sub = stub_sub.build_request("AP2_M_SUB", "ID_AP2_M_SUB", Some(BASE_EVAL_TS));
    req_sub
        .ap2_bundle
        .as_mut()
        .unwrap()
        .trusted_keys
        .merchant_public_jwk = Some(serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "y": "fffffffffffffffffffffffffffffffffffffffffff"
    }));
    let res_sub = e_sub.evaluate_at(&cred, &req_sub, BASE_EVAL_TS);
    assert_eq!(res_sub.decision, Decision::Block);
    assert_eq!(res_sub.ap2_verified, Some(false));
    assert!(res_sub
        .reason_codes
        .contains(&ReasonCode::AgentClaimMismatchWithVerifiedEvidence));
    assert!(res_sub.permit.is_none());

    // Case 3: Loader accepts packaging/config/trusted_merchants.json and rejects private keys.
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let cfg_path = repo_root
        .join("packaging")
        .join("config")
        .join("trusted_merchants.json");
    let mut e_load = build_default_engine();
    let loaded =
        payguard_core::fixtures::load_trusted_merchant_keys_from_file(&mut e_load, &cfg_path)
            .expect("trusted_merchants.json must load cleanly");
    assert_eq!(loaded, 1);
    assert!(e_load
        .merchants
        .get(MERCHANT_AMAZON_IN)
        .and_then(|m| m.public_jwk.as_ref())
        .is_some());

    let bad_path = std::env::temp_dir().join(format!(
        "payguard_bad_merchant_key_{}.json",
        std::process::id()
    ));
    let bad_json = serde_json::json!({
        "schema_version": "payguard.trusted_merchants.v1",
        "trust_anchor_notice": "test",
        "merchants": [{
            "merchant_id": "MERCHANT_AMAZON_IN",
            "display_name": "Amazon India",
            "public_jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": "q8CZI6EZZs-vBlaZ7J5_fqmV3QRRRjKSSLyU9cDj4iM",
                "y": "qV9FW1WaCI0UxFiC3YbNFu5pBzoEFsCeLWixraq2FKQ",
                "d": "should-be-rejected"
            }
        }]
    });
    std::fs::write(&bad_path, bad_json.to_string()).unwrap();
    let err = payguard_core::fixtures::load_trusted_merchant_keys_from_file(&mut e_load, &bad_path);
    let _ = std::fs::remove_file(&bad_path);
    assert!(err.is_err(), "loader must reject private key field 'd'");
}
