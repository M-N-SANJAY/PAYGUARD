use std::process::Command;

use payguard_core::fixtures::{
    agent_001_credential, base_valid_request, build_default_engine, BASE_EVAL_TS,
};
use payguard_core::{
    rfc8785_sha256_hex, rfc8785_value_sha256_hex, GENESIS_EVENT_HASH_HEX, VPEB_SCHEMA_VERSION,
};
use serde_json::{json, Value};

fn make_bundle(tx_id: &str, idem: &str) -> Value {
    let mut engine = build_default_engine();
    let req = base_valid_request(tx_id, idem);
    let (resp, snap) =
        engine.evaluate_at_with_evidence(&agent_001_credential(), &req, BASE_EVAL_TS);
    let permit_id = resp.permit.as_ref().map(|p| p.permit_id.clone());
    let mut ev1 = json!({
        "event_id": format!("evt-{tx_id}-1"),
        "permit_id": permit_id,
        "tx_id": snap.tx_id,
        "sequence_number": 1,
        "event_type": "AUTHORIZATION_EVALUATED",
        "occurred_at": snap.evaluated_at,
        "recorded_at": snap.evaluated_at,
        "event_source": "RUST_CORE",
        "payload": {"decision": snap.policy_evaluation.engine_decision},
        "prev_event_hash": GENESIS_EVENT_HASH_HEX
    });
    let ev_hash = rfc8785_sha256_hex(&ev1).unwrap();
    ev1.as_object_mut()
        .unwrap()
        .insert("event_hash".to_string(), Value::String(ev_hash.clone()));

    let evidence = json!({
        "transaction": {
            "bundle_id": format!("VPEB_{tx_id}"),
            "permit_id": permit_id,
            "attempt_id": "00000000-0000-4000-8000-000000000010",
            "tx_id": snap.tx_id,
            "idempotency_key": snap.idempotency_key,
            "request_fingerprint_sha256": snap.request_fingerprint_sha256,
            "mission_id": snap.mission_snapshot.mission_id,
            "currency": snap.price_evidence.currency,
            "amount_minor": snap.price_evidence.merchant_checkout_amount_minor,
            "quantity": snap.tx_quantity,
            "decision": snap.policy_evaluation.engine_decision,
            "lifecycle_state": "HELD",
            "permit_state": "ISSUED",
            "settlement_status": "NOT_SETTLED",
            "checkout_hash": snap.checkout_hash,
            "timestamps": {
                "created_at": snap.evaluated_at,
                "evaluated_at": snap.evaluated_at,
                "permit_issued_at": snap.evaluated_at,
                "permit_expires_at": null,
                "updated_at": snap.evaluated_at
            }
        },
        "participants": {
            "user_ref": "user-1",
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
                "key_references": []
            }
        },
        "mission": snap.mission_snapshot,
        "ap2_evidence": snap.ap2_evidence,
        "policy_evaluation": snap.policy_evaluation,
        "price_evidence": snap.price_evidence,
        "user_decision": snap.user_decision,
        "provider_lifecycle": {
            "provider_name": "payguard-simulated-provider",
            "current_attempt_state": "HELD",
            "current_permit_state": "ISSUED",
            "authorization_status": "PERMIT_ISSUED_NOT_DISPATCHED",
            "capture_status": "NOT_CAPTURED",
            "settlement_status": "NOT_SETTLED",
            "provider_ref": null,
            "capture_ref": null,
            "provider_code": null,
            "provider_idempotency_key": null,
            "capture_idempotency_key": null,
            "events": [ev1]
        },
        "completeness": {
            "status": "PENDING",
            "missing_artifacts": [],
            "notes": []
        }
    });
    let unsigned = json!({
        "schema_version": VPEB_SCHEMA_VERSION,
        "bundle_id": format!("VPEB_{tx_id}"),
        "generated_at": "2026-12-30T00:00:00Z",
        "evidence": evidence
    });
    let digest = rfc8785_value_sha256_hex(&unsigned).unwrap();
    json!({
        "schema_version": VPEB_SCHEMA_VERSION,
        "bundle_id": format!("VPEB_{tx_id}"),
        "generated_at": "2026-12-30T00:00:00Z",
        "evidence": evidence,
        "integrity": {
            "canonicalization": "RFC8785",
            "hash_algorithm": "SHA-256",
            "payload_digest_sha256": digest,
            "event_chain_head_hash": ev_hash,
            "event_chain_length": 1,
            "event_chain_verified": true,
            "signing_status": "HASH_ONLY",
            "signature": null
        }
    })
}

#[test]
fn cli_evidence_verify_json_ndjson_and_tampered() {
    let bin = env!("CARGO_BIN_EXE_payguard");
    let tmp = std::env::temp_dir().join(format!(
        "payguard_vpeb_cli_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let b1 = make_bundle("TX_CLI_1", "IDEM_CLI_1");
    let b2 = make_bundle("TX_CLI_2", "IDEM_CLI_2");

    let json_path = tmp.join("PAYGUARD_EVIDENCE_1.json");
    std::fs::write(&json_path, serde_json::to_string_pretty(&b1).unwrap()).unwrap();
    let out = Command::new(bin)
        .args(["evidence", "verify", json_path.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout={stdout} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("INTEGRITY VALID"));
    assert!(stdout.contains("NOT_PERFORMED"));
    assert!(stdout.contains("HASH_ONLY"));

    let ndjson_path = tmp.join("PAYGUARD_EVIDENCE_BULK.ndjson");
    std::fs::write(
        &ndjson_path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&b1).unwrap(),
            serde_json::to_string(&b2).unwrap()
        ),
    )
    .unwrap();
    let out_nd = Command::new(bin)
        .args([
            "evidence",
            "verify",
            ndjson_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_nd.status.success());
    let reports: Vec<Value> = serde_json::from_slice(&out_nd.stdout).unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r["valid"] == true));

    // Tampered file exits non-zero
    let mut tampered = b1.clone();
    tampered["evidence"]["transaction"]["amount_minor"] = json!(1);
    let bad_path = tmp.join("BAD.json");
    std::fs::write(&bad_path, serde_json::to_string(&tampered).unwrap()).unwrap();
    let out_bad = Command::new(bin)
        .args(["evidence", "verify", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_bad.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}
