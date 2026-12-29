//! Batch 2 unit tests: seller-signed quotes, merchant key lifecycle, Mission DRAFT/USED_UP,
//! version/digest-bound approvals & permits, and stateless authoritative evaluation.

use ed25519_dalek::{Signer, SigningKey};
use payguard_core::fixtures::{
    base_valid_request, mission_001, standard_merchants, AGENT_001_ID, BASE_EVAL_TS,
    MERCHANT_AMAZON_IN, PAYEE_AMAZON_IN, PAYEE_DIVERTED_ATTACKER,
};
use payguard_core::{
    canonical_bytes, canonical_seller_quote_bytes, canonical_sha256_hex, sign_seller_quote,
    verify_seller_quote, AuthoritativeApprovalSnapshot, AuthoritativeEvalInput,
    AuthoritativeMerchantSnapshot, AuthoritativeMissionSnapshot, AuthorizationEngine,
    CanonicalApprovalPayloadV2, CanonicalMissionPayloadV2, Currency, Decision, KeyPurpose, KeyRing,
    MerchantKeyRecord, MerchantKeyStatus, MissionStatus, ReasonCode, RuntimeKeyConfig, RuntimeMode,
    SellerQuotePayload, VersionedSecretKey, CANONICAL_APPROVAL_V2, CANONICAL_MISSION_V2,
};

fn test_keys() -> RuntimeKeyConfig {
    let mk = |id: &str, byte: u8| {
        VersionedSecretKey::new(id, 1, {
            let mut k = [byte; 32];
            k[0] = byte.wrapping_add(1);
            k
        })
        .unwrap()
    };
    RuntimeKeyConfig {
        mode: RuntimeMode::Development,
        agent_auth_keys: KeyRing::from_single_key(KeyPurpose::AgentAuthHmac, mk("agt-k1", 0x41)),
        approval_signing_keys: KeyRing::from_single_key(
            KeyPurpose::ApprovalSigningHmac,
            mk("appr-k1", 0x52),
        ),
        permit_signing_keys: KeyRing::from_single_key(
            KeyPurpose::PermitSigningHmac,
            mk("pmt-k1", 0x63),
        ),
        data_encryption_keys: KeyRing::from_single_key(
            KeyPurpose::DataEncryptionAes256Gcm,
            mk("enc-k1", 0x74),
        ),
    }
}

fn merchant_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn amazon_record() -> payguard_core::MerchantRecord {
    standard_merchants()
        .into_iter()
        .find(|(m, _)| m.merchant_id == MERCHANT_AMAZON_IN)
        .unwrap()
        .0
}

fn make_mission_digest(owner: &str, m: &payguard_core::Mission) -> String {
    canonical_sha256_hex(&CanonicalMissionPayloadV2 {
        schema_version: CANONICAL_MISSION_V2,
        mission_id: &m.mission_id,
        owner_user_id: owner,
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
    })
    .unwrap()
}

#[test]
fn seller_quote_valid_tampered_expired_payee_and_key_lifecycle() {
    let sk1 = merchant_signing_key(0x2A);
    let sk2 = merchant_signing_key(0x3B);
    let merchant = amazon_record();
    let req_base = base_valid_request("TX_Q_1", "IDEM_Q_1");

    let payload = SellerQuotePayload {
        quote_id: "QT_001".to_string(),
        merchant_id: req_base.merchant_id.clone(),
        checkout_domain: req_base.checkout_domain.clone(),
        payee_id: req_base.payee_id.clone(),
        currency: req_base.currency.clone(),
        line_items: req_base.line_items.clone(),
        price_breakdown: req_base.price_breakdown.clone(),
        total_paise: req_base.price_breakdown.final_payable_paise,
        issued_at_unix_ts: BASE_EVAL_TS - 10,
        expires_at_unix_ts: BASE_EVAL_TS + 120,
    };

    let signed = sign_seller_quote(&sk1, "merch-k1", payload.clone()).unwrap();
    let mut req = req_base.clone();
    req.checkout_hash =
        payguard_core::canonical_seller_quote_digest_hex("merch-k1", &payload).unwrap();
    req.seller_quote = Some(signed.clone());

    let keys_active = vec![MerchantKeyRecord {
        key_id: "merch-k1".to_string(),
        key_version: 1,
        public_key_bytes: sk1.verifying_key().to_bytes(),
        status: MerchantKeyStatus::Active,
        expires_at_unix_ts: None,
    }];

    // 1. Valid quote passes
    let verified = verify_seller_quote(&signed, &merchant, &keys_active, &req, BASE_EVAL_TS)
        .expect("valid quote should pass");
    assert_eq!(verified.quote_id, "QT_001");
    assert_eq!(verified.digest_hex, req.checkout_hash);

    // 2. Modified quote fails signature verification
    let mut tampered = signed.clone();
    tampered.payload.total_paise = 1;
    let errs = verify_seller_quote(&tampered, &merchant, &keys_active, &req, BASE_EVAL_TS)
        .expect_err("tampered quote must fail");
    assert!(errs.contains(&ReasonCode::SellerQuoteInvalidSignature));

    // 3. Payee substitution fails
    let mut payee_sub = req.clone();
    payee_sub.payee_id = PAYEE_DIVERTED_ATTACKER.to_string();
    let errs = verify_seller_quote(&signed, &merchant, &keys_active, &payee_sub, BASE_EVAL_TS)
        .expect_err("payee substitution must fail");
    assert!(errs.contains(&ReasonCode::PayeeMismatch));

    // 4. Expired quote fails
    let errs = verify_seller_quote(&signed, &merchant, &keys_active, &req, BASE_EVAL_TS + 120)
        .expect_err("expired quote must fail");
    assert!(errs.contains(&ReasonCode::SellerQuoteExpired));

    // 5. Revoked merchant key fails
    let keys_revoked = vec![MerchantKeyRecord {
        key_id: "merch-k1".to_string(),
        key_version: 1,
        public_key_bytes: sk1.verifying_key().to_bytes(),
        status: MerchantKeyStatus::Revoked,
        expires_at_unix_ts: None,
    }];
    let errs = verify_seller_quote(&signed, &merchant, &keys_revoked, &req, BASE_EVAL_TS)
        .expect_err("revoked key must fail");
    assert!(errs.contains(&ReasonCode::MerchantKeyRevoked));

    // 6. Rotated key: old retired key rejected, new active key accepted
    let keys_rotated = vec![
        MerchantKeyRecord {
            key_id: "merch-k1".to_string(),
            key_version: 1,
            public_key_bytes: sk1.verifying_key().to_bytes(),
            status: MerchantKeyStatus::Retired,
            expires_at_unix_ts: None,
        },
        MerchantKeyRecord {
            key_id: "merch-k2".to_string(),
            key_version: 2,
            public_key_bytes: sk2.verifying_key().to_bytes(),
            status: MerchantKeyStatus::Active,
            expires_at_unix_ts: None,
        },
    ];
    let errs = verify_seller_quote(&signed, &merchant, &keys_rotated, &req, BASE_EVAL_TS)
        .expect_err("retired key must fail");
    assert!(errs.contains(&ReasonCode::MerchantKeyRevoked));

    let msg2 = canonical_seller_quote_bytes("merch-k2", &payload).unwrap();
    let signed2 = payguard_core::SignedSellerQuote {
        payload: payload.clone(),
        signing_key_id: "merch-k2".to_string(),
        signature_hex: hex::encode(sk2.sign(&msg2).to_bytes()),
    };
    let mut req2 = req.clone();
    req2.checkout_hash =
        payguard_core::canonical_seller_quote_digest_hex("merch-k2", &payload).unwrap();
    req2.seller_quote = Some(signed2.clone());
    assert!(verify_seller_quote(&signed2, &merchant, &keys_rotated, &req2, BASE_EVAL_TS).is_ok());
}

#[test]
fn authoritative_eval_enforces_mission_states_version_digest_and_quote() {
    let keys = test_keys();
    let approval_ring = keys.approval_signing_keys.clone();
    let engine = AuthorizationEngine::new_runtime(keys);
    let sk1 = merchant_signing_key(0x77);
    let merchant = amazon_record();

    let mut mission = mission_001();
    mission.require_seller_quote = true;
    mission.max_total_expenditure_paise = 200_000;
    let digest_v1 = make_mission_digest("user-1", &mission);

    let mut req = base_valid_request("TX_AUTH_1", "IDEM_AUTH_1");
    let quote_payload = SellerQuotePayload {
        quote_id: "QT_AUTH_1".to_string(),
        merchant_id: MERCHANT_AMAZON_IN.to_string(),
        checkout_domain: "https://amazon.in".to_string(),
        payee_id: PAYEE_AMAZON_IN.to_string(),
        currency: Currency::inr(),
        line_items: req.line_items.clone(),
        price_breakdown: req.price_breakdown.clone(),
        total_paise: req.price_breakdown.final_payable_paise,
        issued_at_unix_ts: BASE_EVAL_TS - 10,
        expires_at_unix_ts: BASE_EVAL_TS + 60,
    };
    let signed_quote = sign_seller_quote(&sk1, "merch-k1", quote_payload.clone()).unwrap();
    let quote_digest =
        payguard_core::canonical_seller_quote_digest_hex("merch-k1", &quote_payload).unwrap();
    req.checkout_hash = quote_digest.clone();
    req.seller_quote = Some(signed_quote);

    let make_input = |m_status: MissionStatus,
                      approved: bool,
                      with_quote: bool,
                      appr: Option<AuthoritativeApprovalSnapshot>| {
        let mut r = req.clone();
        if !with_quote {
            r.seller_quote = None;
        }
        AuthoritativeEvalInput {
            authenticated_agent_id: AGENT_001_ID.to_string(),
            agent_ap2_public_jwk: None,
            mission: Some(AuthoritativeMissionSnapshot {
                mission: {
                    let mut mm = mission.clone();
                    mm.status = m_status;
                    mm
                },
                canonical_digest_hex: digest_v1.clone(),
                approved,
                spent_paise: 0,
                held_paise: 0,
                qty_bought: 0,
                qty_held: 0,
            }),
            merchant: Some(AuthoritativeMerchantSnapshot {
                merchant: merchant.clone(),
                keys: vec![MerchantKeyRecord {
                    key_id: "merch-k1".to_string(),
                    key_version: 1,
                    public_key_bytes: sk1.verifying_key().to_bytes(),
                    status: MerchantKeyStatus::Active,
                    expires_at_unix_ts: None,
                }],
                previously_paid: true,
                status_active: true,
            }),
            approval: appr,
            recent_attempt_timestamps: vec![],
            ap2_leaf_already_consumed: false,
            external_risk: None,
            require_external_risk: false,
            request: r,
        }
    };

    // Missing seller quote blocks
    let out = engine.evaluate_authoritative(
        &make_input(MissionStatus::Active, true, false, None),
        BASE_EVAL_TS,
    );
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::SellerQuoteRequired));

    // Draft mission blocks
    let out = engine.evaluate_authoritative(
        &make_input(MissionStatus::Draft, false, true, None),
        BASE_EVAL_TS,
    );
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::MissionDraft));

    // UsedUp mission blocks
    let out = engine.evaluate_authoritative(
        &make_input(MissionStatus::UsedUp, true, true, None),
        BASE_EVAL_TS,
    );
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::MissionUsedUp));

    // Valid active approved mission + valid seller quote ALLOWs & caps permit expiry at quote expiry
    let out = engine.evaluate_authoritative(
        &make_input(MissionStatus::Active, true, true, None),
        BASE_EVAL_TS,
    );
    assert_eq!(out.response.decision, Decision::Allow);
    let permit = out.response.permit.expect("permit must be minted");
    assert_eq!(permit.mission_version, 1);
    assert_eq!(permit.mission_digest_hex, digest_v1);
    assert_eq!(
        permit.seller_quote_digest_hex.as_deref(),
        Some(quote_digest.as_str())
    );
    assert_eq!(permit.expires_at_unix_ts, BASE_EVAL_TS + 60);

    // Pre-dispatch permit verification passes on matching v1, fails after mission modification (v2) or revocation
    assert!(engine
        .verify_authoritative_permit(
            &permit,
            MissionStatus::Active,
            1,
            &digest_v1,
            true,
            mission.valid_from_unix_ts,
            mission.valid_until_unix_ts,
            BASE_EVAL_TS + 1,
        )
        .is_ok());
    assert_eq!(
        engine.verify_authoritative_permit(
            &permit,
            MissionStatus::Active,
            2,
            &digest_v1,
            true,
            mission.valid_from_unix_ts,
            mission.valid_until_unix_ts,
            BASE_EVAL_TS + 1,
        ),
        Err(ReasonCode::MissionVersionMismatch)
    );
    assert_eq!(
        engine.verify_authoritative_permit(
            &permit,
            MissionStatus::Revoked,
            1,
            &digest_v1,
            true,
            mission.valid_from_unix_ts,
            mission.valid_until_unix_ts,
            BASE_EVAL_TS + 1,
        ),
        Err(ReasonCode::MissionRevokedBeforeDispatch)
    );

    // Approval bound to old version fails
    let mut bad_req_input = make_input(MissionStatus::Active, true, true, None);
    let appr_key_id = approval_ring.active().key_id.clone();
    let appr_bytes = canonical_bytes(&CanonicalApprovalPayloadV2 {
        schema_version: CANONICAL_APPROVAL_V2,
        approval_token_id: "APPR_OLD_V",
        signing_key_id: &appr_key_id,
        mission_id: &mission.mission_id,
        mission_version: 99,
        mission_digest_hex: &digest_v1,
        tx_id: &req.tx_id,
        checkout_hash: &req.checkout_hash,
        merchant_id: &req.merchant_id,
        payee_id: &req.payee_id,
        amount_paise: req.price_breakdown.final_payable_paise,
        currency: "INR",
        issued_at_unix_ts: BASE_EVAL_TS - 10,
        expires_at_unix_ts: BASE_EVAL_TS + 120,
    })
    .unwrap();
    let (sig_kid, _, tag_hex) = approval_ring.sign_hmac_hex(&appr_bytes);
    bad_req_input.request.approval_token = Some("APPR_OLD_V".to_string());
    bad_req_input.approval = Some(AuthoritativeApprovalSnapshot {
        approval_id: "APPR_OLD_V".to_string(),
        mission_id: mission.mission_id.clone(),
        mission_version: 99,
        mission_digest_hex: digest_v1.clone(),
        tx_id: req.tx_id.clone(),
        checkout_hash: req.checkout_hash.clone(),
        merchant_id: req.merchant_id.clone(),
        payee_id: req.payee_id.clone(),
        amount_paise: req.price_breakdown.final_payable_paise,
        currency: Currency::inr(),
        signing_key_id: sig_kid,
        hmac_tag_hex: tag_hex,
        issued_at_unix_ts: BASE_EVAL_TS - 10,
        expires_at_unix_ts: BASE_EVAL_TS + 120,
        consumed: false,
        voided: false,
    });
    let out = engine.evaluate_authoritative(&bad_req_input, BASE_EVAL_TS);
    assert_eq!(out.response.decision, Decision::Block);
    assert!(out
        .response
        .reason_codes
        .contains(&ReasonCode::ApprovalMissionVersionMismatch));
}
