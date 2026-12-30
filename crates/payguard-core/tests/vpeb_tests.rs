use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use payguard_core::fixtures::{
    agent_001_credential, base_valid_request, build_default_engine, build_engine_with_python_ap2,
    BASE_EVAL_TS,
};
use payguard_core::{
    rfc8785_canonical_bytes, rfc8785_sha256_hex, rfc8785_value_sha256_hex, sha256_b64url,
    verify_vpeb_json, verify_vpeb_ndjson, Ap2FlowMode, Ap2VerificationRequest, CheckStatus,
    Decision, JcsError, ReasonCode, RuleEvalResult, GENESIS_EVENT_HASH_HEX, POLICY_RULESET_VERSION,
    RULE_10_VELOCITY_AND_RISK, RULE_1_AGENT_AUTHENTICATION, RULE_2_MISSION_VALIDITY,
    RULE_3_PRICE_BREAKDOWN_AND_DRIFT, RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
    RULE_5_QUANTITY_AND_BUDGET, RULE_6_IDEMPOTENCY_PROTECTION, RULE_7_APPROVAL_BINDING,
    RULE_8_PROMPT_INJECTION_RESISTANCE, RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION, VPEB_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn make_sealed_bundle_from_snapshot(
    snap: &payguard_core::EvidenceSnapshot,
    bundle_id: &str,
    events: Vec<Value>,
    signing_key: Option<&SigningKey>,
    completeness_status: &str,
    missing: Vec<Value>,
) -> Value {
    let permit_id = snap
        .permit_summary
        .as_ref()
        .map(|p| Value::String(p.permit_id.clone()))
        .unwrap_or(Value::Null);
    let evidence = json!({
        "transaction": {
            "bundle_id": bundle_id,
            "permit_id": permit_id,
            "attempt_id": "00000000-0000-4000-8000-000000000001",
            "tx_id": snap.tx_id,
            "idempotency_key": snap.idempotency_key,
            "request_fingerprint_sha256": snap.request_fingerprint_sha256,
            "mission_id": snap.mission_snapshot.mission_id,
            "currency": snap.price_evidence.currency,
            "amount_minor": snap.price_evidence.merchant_checkout_amount_minor,
            "quantity": snap.tx_quantity,
            "decision": snap.policy_evaluation.engine_decision,
            "lifecycle_state": if snap.policy_evaluation.engine_decision == Decision::Block { "BLOCKED" } else { "SUCCEEDED" },
            "permit_state": snap.permit_summary.as_ref().map(|_| "CAPTURED"),
            "settlement_status": if snap.policy_evaluation.engine_decision == Decision::Block { "NOT_SETTLED" } else { "CAPTURED_NOT_SETTLED" },
            "checkout_hash": snap.checkout_hash,
            "timestamps": {
                "created_at": snap.evaluated_at,
                "evaluated_at": snap.evaluated_at,
                "permit_issued_at": snap.permit_summary.as_ref().map(|p| p.issued_at.clone()),
                "permit_expires_at": snap.permit_summary.as_ref().map(|p| p.expires_at.clone()),
                "updated_at": snap.evaluated_at
            }
        },
        "participants": {
            "user_ref": "user-test-1",
            "agent": {
                "registered_agent_id": snap.authenticated_agent_id,
                "claimed_agent_id": snap.claimed_agent_id,
                "authenticated_agent_id": snap.authenticated_agent_id,
                "registration_status": "REGISTERED",
                "payment_authority_active": true,
                "capability_grant": null,
                "key_references": []
            },
            "merchant": {
                "merchant_id": snap.merchant_snapshot.merchant_id,
                "display_name": snap.merchant_snapshot.display_name,
                "canonical_domain": snap.merchant_snapshot.canonical_domain,
                "checkout_domain": snap.merchant_snapshot.checkout_domain,
                "payee_id": snap.merchant_snapshot.payee_id,
                "registered_payee_id": snap.merchant_snapshot.registered_payee_id,
                "verification_status": snap.merchant_snapshot.verification_status,
                "previously_paid": snap.merchant_snapshot.previously_paid,
                "key_references": snap.merchant_snapshot.key_references
            }
        },
        "mission": snap.mission_snapshot,
        "ap2_evidence": snap.ap2_evidence,
        "policy_evaluation": snap.policy_evaluation,
        "price_evidence": snap.price_evidence,
        "user_decision": snap.user_decision,
        "provider_lifecycle": {
            "provider_name": "payguard-simulated-provider",
            "current_attempt_state": if snap.policy_evaluation.engine_decision == Decision::Block { "BLOCKED" } else { "SUCCEEDED" },
            "current_permit_state": snap.permit_summary.as_ref().map(|_| "CAPTURED"),
            "authorization_status": if snap.policy_evaluation.engine_decision == Decision::Block { "BLOCKED_BEFORE_DISPATCH" } else { "AUTHORIZED_AT_PROVIDER" },
            "capture_status": if snap.policy_evaluation.engine_decision == Decision::Block { "NOT_CAPTURED" } else { "CAPTURED" },
            "settlement_status": if snap.policy_evaluation.engine_decision == Decision::Block { "NOT_SETTLED" } else { "CAPTURED_NOT_SETTLED" },
            "provider_ref": null,
            "capture_ref": null,
            "provider_code": null,
            "provider_idempotency_key": null,
            "capture_idempotency_key": null,
            "events": events
        },
        "completeness": {
            "status": completeness_status,
            "missing_artifacts": missing,
            "notes": []
        }
    });

    let unsigned = json!({
        "schema_version": VPEB_SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "generated_at": "2026-12-30T00:00:00Z",
        "evidence": evidence
    });
    let digest = rfc8785_value_sha256_hex(&unsigned).unwrap();
    let head = events
        .last()
        .and_then(|e| e.get("event_hash").cloned())
        .unwrap_or(Value::Null);
    let (signing_status, sig_val) = if let Some(sk) = signing_key {
        let dig_bytes = hex::decode(&digest).unwrap();
        let sig = sk.sign(&dig_bytes);
        (
            "ED25519_SIGNED",
            json!({
                "algorithm": "Ed25519",
                "key_id": "test-ev-k1",
                "public_key_hex": hex::encode(sk.verifying_key().to_bytes()),
                "signature_hex": hex::encode(sig.to_bytes()),
                "signed_at": "2026-12-30T00:00:00Z"
            }),
        )
    } else {
        ("HASH_ONLY", Value::Null)
    };

    json!({
        "schema_version": VPEB_SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "generated_at": "2026-12-30T00:00:00Z",
        "evidence": evidence,
        "integrity": {
            "canonicalization": "RFC8785",
            "hash_algorithm": "SHA-256",
            "payload_digest_sha256": digest,
            "event_chain_head_hash": head,
            "event_chain_length": events.len(),
            "event_chain_verified": true,
            "signing_status": signing_status,
            "signature": sig_val
        }
    })
}

fn make_event(seq: u64, prev: &str, tx_id: &str, permit_id: Option<&str>, ev_type: &str) -> Value {
    let mut obj = json!({
        "event_id": format!("evt-{seq}"),
        "permit_id": permit_id,
        "tx_id": tx_id,
        "sequence_number": seq,
        "event_type": ev_type,
        "occurred_at": "2026-12-30T00:00:00Z",
        "recorded_at": "2026-12-30T00:00:00Z",
        "event_source": "RUST_CORE",
        "payload": { "seq": seq },
        "prev_event_hash": prev
    });
    let hash = rfc8785_sha256_hex(&obj).unwrap();
    obj.as_object_mut()
        .unwrap()
        .insert("event_hash".to_string(), Value::String(hash));
    obj
}

#[test]
fn jcs_rfc8785_utf16_key_ordering_and_float_rejection() {
    // Classic RFC 8785 §3.2.3 property ordering test (integer-safe keys only)
    let val = json!({
        "\u{20ac}": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u{0080}": "Control",
        "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
        "\u{1f600}": "Emoji",
        "b": "Latin b"
    });
    let canon = String::from_utf8(rfc8785_canonical_bytes(&val).unwrap()).unwrap();
    // UTF-16 code unit order: \r (0x000D) < "1" (0x0031) < "b" (0x0062) < \u0080 (0x0080) < \u20ac (0x20AC) < 😀 (0xD83D 0xDE00) < דּ (0xFB33)
    assert_eq!(
        canon,
        "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"b\":\"Latin b\",\"\u{0080}\":\"Control\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
    );
    let digest = rfc8785_value_sha256_hex(&val).unwrap();
    assert_eq!(digest.len(), 64);

    // Floats must fail closed.
    let float_val = json!({"amount": 12.34});
    assert_eq!(
        rfc8785_canonical_bytes(&float_val),
        Err(JcsError::FloatingPointNotSupported)
    );
}

#[test]
fn rules_trace_captures_all_10_rules_and_short_circuits() {
    let mut engine = build_default_engine();
    let req = base_valid_request("TX_VPEB_R1_FAIL", "IDEM_VPEB_R1_FAIL");
    let bad_cred = payguard_core::AgentCredential {
        presenting_id: "UNKNOWN_AGENT".to_string(),
        secret_token: "bad-secret".to_string(),
    };
    let (resp, snap) = engine.evaluate_at_with_evidence(&bad_cred, &req, BASE_EVAL_TS);
    assert_eq!(resp.decision, Decision::Block);
    assert_eq!(
        resp.reason_codes,
        vec![ReasonCode::AgentAuthenticationFailed]
    );
    assert_eq!(
        snap.policy_evaluation.ruleset_version,
        POLICY_RULESET_VERSION
    );
    assert_eq!(snap.policy_evaluation.rules.len(), 10);
    assert!(snap.policy_evaluation.short_circuited);
    assert_eq!(
        snap.policy_evaluation.short_circuit_rule_id.as_deref(),
        Some(RULE_1_AGENT_AUTHENTICATION)
    );
    let r1 = snap
        .policy_evaluation
        .rules
        .iter()
        .find(|r| r.rule_id == RULE_1_AGENT_AUTHENTICATION)
        .unwrap();
    assert_eq!(r1.result, RuleEvalResult::Fail);
    // Downstream rules MUST be NOT_EVALUATED (never falsely PASS)
    for id in [
        RULE_2_MISSION_VALIDITY,
        RULE_3_PRICE_BREAKDOWN_AND_DRIFT,
        RULE_4_MERCHANT_AND_PAYEE_VERIFICATION,
        RULE_5_QUANTITY_AND_BUDGET,
        RULE_6_IDEMPOTENCY_PROTECTION,
        RULE_7_APPROVAL_BINDING,
        RULE_8_PROMPT_INJECTION_RESISTANCE,
        RULE_9_AP2_CRYPTOGRAPHIC_VERIFICATION,
        RULE_10_VELOCITY_AND_RISK,
    ] {
        let rec = snap
            .policy_evaluation
            .rules
            .iter()
            .find(|r| r.rule_id == id)
            .unwrap();
        assert_eq!(
            rec.result,
            RuleEvalResult::NotEvaluated,
            "rule {id} should be NOT_EVALUATED"
        );
    }

    // Missing mission short-circuits at Rule 2.
    let mut missing_m_req = base_valid_request("TX_VPEB_R2_MISS", "IDEM_VPEB_R2_MISS");
    missing_m_req.mission_id = "MISSION_DOES_NOT_EXIST".to_string();
    let (resp2, snap2) =
        engine.evaluate_at_with_evidence(&agent_001_credential(), &missing_m_req, BASE_EVAL_TS);
    assert_eq!(resp2.decision, Decision::Block);
    assert_eq!(
        snap2.policy_evaluation.short_circuit_rule_id.as_deref(),
        Some(RULE_2_MISSION_VALIDITY)
    );
    assert!(!snap2.mission_snapshot.present);
}

#[test]
fn ap2_autonomous_and_direct_artifacts_preserved_verbatim() {
    let ap2_dir = repo_root().join("fixtures").join("ap2");
    let cred = agent_001_credential();

    // Autonomous flow
    let auto_raw = std::fs::read_to_string(ap2_dir.join("valid_autonomous_bundle.json")).unwrap();
    let auto_bundle: Ap2VerificationRequest = serde_json::from_str(&auto_raw).unwrap();
    let auto_ts = auto_bundle.evaluation_unix_ts;
    let mut engine = build_engine_with_python_ap2(repo_root());
    let mut auto_req = base_valid_request(&auto_bundle.tx_id, "IDEM_VPEB_AUTO");
    auto_req.checkout_hash = sha256_b64url(&auto_bundle.artifacts.checkout_jwt);
    auto_req.evaluation_unix_ts = Some(auto_ts);
    auto_req.ap2_bundle = Some(auto_bundle.clone());
    let (resp, snap) = engine.evaluate_at_with_evidence(&cred, &auto_req, auto_ts);
    assert_eq!(
        resp.decision,
        Decision::Allow,
        "reasons: {:?}",
        resp.reason_codes
    );
    assert!(snap.ap2_evidence.present);
    assert_eq!(snap.ap2_evidence.flow_mode, Some(Ap2FlowMode::Autonomous));
    assert_eq!(snap.ap2_evidence.verification_status, "VERIFIED");
    assert_eq!(snap.ap2_evidence.spec_version, "v0.2");
    assert_eq!(
        snap.ap2_evidence.adapter_contract_version,
        "payguard.ap2.v1"
    );

    // Must contain original verbatim checkout chain, payment chain, merchant checkout JWT
    let chk_chain = snap
        .ap2_evidence
        .artifacts
        .iter()
        .find(|a| a.role == "CHECKOUT_MANDATE_CHAIN")
        .expect("CHECKOUT_MANDATE_CHAIN missing");
    assert_eq!(
        chk_chain.original_content,
        auto_bundle.artifacts.checkout_mandate_token
    );
    assert_eq!(
        chk_chain.sha256_hex,
        hex::encode(Sha256::digest(chk_chain.original_content.as_bytes()))
    );
    let mjwt = snap
        .ap2_evidence
        .artifacts
        .iter()
        .find(|a| a.role == "MERCHANT_CHECKOUT_JWT")
        .expect("MERCHANT_CHECKOUT_JWT missing");
    assert_eq!(mjwt.original_content, auto_bundle.artifacts.checkout_jwt);
    assert!(snap
        .ap2_evidence
        .artifacts
        .iter()
        .any(|a| a.role == "OPEN_CHECKOUT_MANDATE"));
    assert!(snap
        .ap2_evidence
        .artifacts
        .iter()
        .any(|a| a.role == "CLOSED_PAYMENT_MANDATE"));

    // Permit summary MUST NOT contain hmac_tag_hex or private JWK scalar `d`
    let snap_json = serde_json::to_string(&snap).unwrap();
    assert!(!snap_json.contains("hmac_tag_hex"));
    assert!(!snap_json.contains("\"d\":"));

    // Direct flow
    let direct_raw = std::fs::read_to_string(ap2_dir.join("valid_direct_bundle.json")).unwrap();
    let direct_bundle: Ap2VerificationRequest = serde_json::from_str(&direct_raw).unwrap();
    let direct_ts = direct_bundle.evaluation_unix_ts;
    let mut e_direct = build_engine_with_python_ap2(repo_root());
    let mut direct_req = base_valid_request(&direct_bundle.tx_id, "IDEM_VPEB_DIRECT");
    direct_req.checkout_hash = sha256_b64url(&direct_bundle.artifacts.checkout_jwt);
    direct_req.evaluation_unix_ts = Some(direct_ts);
    direct_req.ap2_bundle = Some(direct_bundle.clone());
    let (resp_d, snap_d) = e_direct.evaluate_at_with_evidence(&cred, &direct_req, direct_ts);
    assert_eq!(
        resp_d.decision,
        Decision::Allow,
        "reasons: {:?}",
        resp_d.reason_codes
    );
    assert_eq!(snap_d.ap2_evidence.flow_mode, Some(Ap2FlowMode::Direct));
    assert_eq!(snap_d.ap2_evidence.verification_status, "VERIFIED");
    let closed_chk = snap_d
        .ap2_evidence
        .artifacts
        .iter()
        .find(|a| a.role == "CLOSED_CHECKOUT_MANDATE")
        .expect("CLOSED_CHECKOUT_MANDATE missing");
    assert_eq!(
        closed_chk.original_content,
        direct_bundle.artifacts.checkout_mandate_token
    );
    assert!(snap_d
        .ap2_evidence
        .artifacts
        .iter()
        .any(|a| a.role == "CLOSED_PAYMENT_MANDATE"));

    // Tampered AP2 bundle preserves failed verification status
    let tamp_raw =
        std::fs::read_to_string(ap2_dir.join("tampered_autonomous_bundle.json")).unwrap();
    let tamp_bundle: Ap2VerificationRequest = serde_json::from_str(&tamp_raw).unwrap();
    let tamp_ts = tamp_bundle.evaluation_unix_ts;
    let mut e_tamp = build_engine_with_python_ap2(repo_root());
    let mut req_tamp = base_valid_request(&tamp_bundle.tx_id, "IDEM_VPEB_TAMP");
    req_tamp.checkout_hash = sha256_b64url(&tamp_bundle.artifacts.checkout_jwt);
    req_tamp.evaluation_unix_ts = Some(tamp_ts);
    req_tamp.ap2_bundle = Some(tamp_bundle);
    let (resp_t, snap_t) = e_tamp.evaluate_at_with_evidence(&cred, &req_tamp, tamp_ts);
    assert_eq!(resp_t.decision, Decision::Block);
    assert_eq!(snap_t.ap2_evidence.verification_status, "FAILED");
}

#[test]
fn vpeb_verifier_detects_tampering_reordering_broken_chain_and_unsigned_status() {
    let mut engine = build_default_engine();
    let req = base_valid_request("TX_VPEB_INT_1", "IDEM_VPEB_INT_1");
    let (resp, snap) =
        engine.evaluate_at_with_evidence(&agent_001_credential(), &req, BASE_EVAL_TS);
    let permit_id = resp.permit.as_ref().map(|p| p.permit_id.as_str());

    let ev1 = make_event(
        1,
        GENESIS_EVENT_HASH_HEX,
        &snap.tx_id,
        permit_id,
        "AUTHORIZATION_EVALUATED",
    );
    let ev2 = make_event(
        2,
        ev1["event_hash"].as_str().unwrap(),
        &snap.tx_id,
        permit_id,
        "PERMIT_ISSUED",
    );

    // 1. Valid HASH_ONLY bundle — signature check must be NOT_PERFORMED, never PASS.
    let bundle = make_sealed_bundle_from_snapshot(
        &snap,
        "VPEB_TEST_1",
        vec![ev1.clone(), ev2.clone()],
        None,
        "COMPLETE",
        vec![],
    );
    let raw = serde_json::to_string(&bundle).unwrap();
    let rep = verify_vpeb_json(&raw, None);
    assert!(rep.valid, "errors: {:?}", rep.errors);
    assert_eq!(rep.signing_status.as_deref(), Some("HASH_ONLY"));
    let sig_check = rep
        .checks
        .iter()
        .find(|c| c.name == "digital_signature")
        .unwrap();
    assert_eq!(sig_check.status, CheckStatus::NotPerformed);

    // 2. Modified payload fails digest check.
    let mut bad_payload = bundle.clone();
    bad_payload["evidence"]["transaction"]["amount_minor"] = json!(999999);
    let rep_bad = verify_vpeb_json(&serde_json::to_string(&bad_payload).unwrap(), None);
    assert!(!rep_bad.valid);
    assert!(rep_bad
        .checks
        .iter()
        .any(|c| c.name == "bundle_digest_sha256" && c.status == CheckStatus::Fail));

    // 3. Reordered events fail chain check.
    let mut reordered = bundle.clone();
    reordered["evidence"]["provider_lifecycle"]["events"] = json!([ev2.clone(), ev1.clone()]);
    let rep_reord = verify_vpeb_json(&serde_json::to_string(&reordered).unwrap(), None);
    assert!(!rep_reord.valid);
    assert!(rep_reord
        .checks
        .iter()
        .any(|c| c.name == "event_hash_chain" && c.status == CheckStatus::Fail));

    // 4. Missing event fails chain check.
    let mut missing_ev = bundle.clone();
    missing_ev["evidence"]["provider_lifecycle"]["events"] = json!([ev2.clone()]);
    let rep_miss = verify_vpeb_json(&serde_json::to_string(&missing_ev).unwrap(), None);
    assert!(!rep_miss.valid);
    assert!(rep_miss
        .checks
        .iter()
        .any(|c| c.name == "event_hash_chain" && c.status == CheckStatus::Fail));

    // 5. Unsupported schema version fails.
    let mut bad_ver = bundle.clone();
    bad_ver["schema_version"] = json!("payguard.vpeb.v99");
    let rep_ver = verify_vpeb_json(&serde_json::to_string(&bad_ver).unwrap(), None);
    assert!(!rep_ver.valid);

    // 6. ED25519_SIGNED bundle verifies with trusted key and flags untrusted without key.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let signed_bundle = make_sealed_bundle_from_snapshot(
        &snap,
        "VPEB_TEST_SIGNED",
        vec![ev1, ev2],
        Some(&sk),
        "PARTIAL",
        vec![json!({"category": "AP2_RECEIPT", "required": false, "reason": "No receipt"})],
    );
    let signed_raw = serde_json::to_string(&signed_bundle).unwrap();
    let rep_signed = verify_vpeb_json(&signed_raw, Some(&pub_hex));
    assert!(rep_signed.valid, "errors: {:?}", rep_signed.errors);
    assert_eq!(rep_signed.completeness_status.as_deref(), Some("PARTIAL"));
    assert_eq!(
        rep_signed.missing_artifacts,
        vec!["AP2_RECEIPT".to_string()]
    );
    assert_eq!(
        rep_signed
            .checks
            .iter()
            .find(|c| c.name == "digital_signature")
            .unwrap()
            .status,
        CheckStatus::Pass
    );
    let rep_untrusted = verify_vpeb_json(&signed_raw, None);
    assert_eq!(
        rep_untrusted
            .checks
            .iter()
            .find(|c| c.name == "digital_signature")
            .unwrap()
            .status,
        CheckStatus::UnverifiedTrustAnchor
    );

    // 7. NDJSON multi-record verification
    let ndjson = format!("{raw}\n{signed_raw}\n");
    let reports = verify_vpeb_ndjson(&ndjson, Some(&pub_hex));
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.valid));
}
