//! Integration tests for the persistent NDJSON Rust worker (`payguard worker`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

const WORKER_CONTRACT_VERSION: &str = "payguard.worker.v1";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

struct WorkerProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl WorkerProc {
    fn spawn(provider_mode: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_payguard"))
            .args([
                "worker",
                "--provider-mode",
                provider_mode,
                "--workspace-root",
                workspace_root().to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn payguard worker");
        let stdin = child.stdin.take().expect("worker stdin");
        let stdout = BufReader::new(child.stdout.take().expect("worker stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, line: &str) -> Value {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).unwrap();
        assert!(n > 0, "worker closed stdout unexpectedly");
        serde_json::from_str(&resp_line).expect("worker stdout must be valid JSON")
    }

    fn send(&mut self, payload: Value) -> Value {
        let line = serde_json::to_string(&payload).unwrap();
        self.send_raw(&line)
    }
}

impl Drop for WorkerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sample_tx_request(
    tx_id: &str,
    idem_key: &str,
    claimed_agent_id: &str,
    unit_price_paise: u64,
    qty: u32,
) -> Value {
    let total = unit_price_paise * u64::from(qty);
    json!({
        "tx_id": tx_id,
        "idempotency_key": idem_key,
        "claimed_agent_id": claimed_agent_id,
        "mission_id": "MISSION_001",
        "expected_mission_version": 1,
        "merchant_id": "MERCHANT_AMAZON_IN",
        "checkout_domain": "https://amazon.in",
        "payee_id": "PAYEE_AMAZON_IN_001",
        "currency": "INR",
        "expected_total_paise": total,
        "line_items": [
            {
                "item_id": "TKT-CONCERT-STD",
                "title": "Concert Ticket Standard",
                "quantity": qty,
                "unit_price_paise": unit_price_paise
            }
        ],
        "price_breakdown": {
            "items_subtotal_paise": total,
            "tax_paise": 0,
            "shipping_paise": 0,
            "fees": [],
            "discount_paise": 0,
            "final_payable_paise": total
        },
        "checkout_hash": format!("chk_{tx_id}"),
        "evaluation_unix_ts": 1700000000,
        "approval_token": null,
        "untrusted_agent_context": null,
        "ap2_bundle": null
    })
}

#[test]
fn worker_rejects_malformed_and_preserves_state_and_dispatch_lifecycle() {
    let mut w = WorkerProc::spawn("approve");

    // 1. Initial health check.
    let h1 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "h-1",
        "op": "health"
    }));
    assert_eq!(h1["ok"], true);
    let instance_id = h1["health"]["worker_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Malformed JSON, unknown op, extra field, wrong contract version all fail cleanly
    //    without terminating the worker.
    let bad_json = w.send_raw("{not valid json");
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error_code"], "MALFORMED_REQUEST");

    let bad_op = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "bad-op",
        "op": "delete_everything"
    }));
    assert_eq!(bad_op["ok"], false);
    assert_eq!(bad_op["error_code"], "MALFORMED_REQUEST");

    let extra_field = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "bad-extra",
        "op": "health",
        "trusted_now": 123
    }));
    assert_eq!(extra_field["ok"], false);
    assert_eq!(extra_field["error_code"], "MALFORMED_REQUEST");

    let bad_ver = w.send(json!({
        "contract_version": "payguard.worker.v999",
        "request_id": "bad-ver",
        "op": "health"
    }));
    assert_eq!(bad_ver["ok"], false);
    assert_eq!(bad_ver["error_code"], "UNSUPPORTED_CONTRACT_VERSION");

    // 3. Unregistered agent (including old hardcoded Phase 1 secret) MUST fail auth.
    let unreg = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "auth-unreg",
        "op": "authorize",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "payguard-test-agent-001-token",
        "request": sample_tx_request("TX_UNREG", "ID_UNREG", "AGENT_001", 50_000, 1)
    }));
    assert_eq!(unreg["ok"], true);
    assert_eq!(unreg["authorization"]["decision"], "BLOCK");
    assert!(unreg["authorization"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "AGENT_AUTHENTICATION_FAILED"));

    // 4. Register AGENT_001 with a fresh token.
    let reg = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "reg-1",
        "op": "register_agent",
        "agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001"
    }));
    assert_eq!(reg["ok"], true);
    assert_eq!(reg["agent_registered"]["agent_id"], "AGENT_001");

    // 5. Spoofed claimed_agent_id is blocked by Rust.
    let spoof = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "auth-spoof",
        "op": "authorize",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "request": sample_tx_request("TX_SPOOF", "ID_SPOOF", "AGENT_002", 50_000, 1)
    }));
    assert_eq!(spoof["authorization"]["decision"], "BLOCK");
    assert!(spoof["authorization"]["reason_codes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "AGENT_IDENTITY_SPOOFING"));

    // 6. Valid authorization (1 ticket @ ₹750 = ₹750) -> ALLOW.
    let auth1_req = sample_tx_request("TX_W_1", "ID_W_1", "AGENT_001", 75_000, 1);
    let auth1 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "auth-1",
        "op": "authorize",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "request": auth1_req
    }));
    assert_eq!(auth1["authorization"]["decision"], "ALLOW");
    let permit_id = auth1["authorization"]["permit"]["permit_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 7. Exact idempotent retry returns same permit without double-reserving.
    let retry = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "auth-1-retry",
        "op": "authorize",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "request": auth1_req
    }));
    assert_eq!(retry["authorization"]["decision"], "ALLOW");
    assert_eq!(retry["authorization"]["is_idempotent_replay"], true);
    assert_eq!(
        retry["authorization"]["permit"]["permit_id"]
            .as_str()
            .unwrap(),
        permit_id
    );

    // 8. Second distinct request (2 tickets @ ₹500 = ₹1,000) exceeds cumulative budget (₹1,750 > ₹1,600)
    //    and cumulative qty (3 > 2), proving engine state persisted in-process.
    let auth2 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "auth-2",
        "op": "authorize",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "request": sample_tx_request("TX_W_2", "ID_W_2", "AGENT_001", 50_000, 2)
    }));
    assert_eq!(auth2["authorization"]["decision"], "BLOCK");
    let codes2 = auth2["authorization"]["reason_codes"].as_array().unwrap();
    assert!(codes2.iter().any(|c| c == "CUMULATIVE_BUDGET_EXCEEDED"));
    assert!(codes2.iter().any(|c| c == "CUMULATIVE_QUANTITY_EXCEEDED"));

    // 9. Dispatch unknown tx_id -> BLOCKED(PERMIT_NOT_FOUND), 0 provider calls.
    let d_missing = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "disp-missing",
        "op": "dispatch",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "tx_id": "TX_DOES_NOT_EXIST"
    }));
    assert_eq!(d_missing["dispatch"]["outcome"], "BLOCKED");
    assert_eq!(d_missing["dispatch"]["reason_code"], "PERMIT_NOT_FOUND");
    assert_eq!(d_missing["dispatch"]["provider_calls_received"], 0);

    // 10. Dispatch valid TX_W_1 once -> PROVIDER_AUTHORIZED, calls == 1.
    let d1 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "disp-1",
        "op": "dispatch",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "tx_id": "TX_W_1"
    }));
    assert_eq!(d1["dispatch"]["outcome"], "PROVIDER_AUTHORIZED");
    assert_eq!(d1["dispatch"]["provider_calls_received"], 1);
    assert_eq!(
        d1["dispatch"]["settlement_status"],
        "AUTHORIZED_AT_PROVIDER_NOT_CAPTURED"
    );

    // 11. Second dispatch of TX_W_1 -> BLOCKED(PERMIT_ALREADY_CAPTURED), calls stays 1.
    let d2 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "disp-2",
        "op": "dispatch",
        "presenting_agent_id": "AGENT_001",
        "secret_token": "worker-fresh-secret-001",
        "tx_id": "TX_W_1"
    }));
    assert_eq!(d2["dispatch"]["outcome"], "BLOCKED");
    assert_eq!(d2["dispatch"]["reason_code"], "PERMIT_ALREADY_CAPTURED");
    assert_eq!(d2["dispatch"]["provider_calls_received"], 1);

    // 12. Mission ledger & worker instance ID confirm one live persistent engine.
    let m = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "inspect-1",
        "op": "inspect_mission",
        "mission_id": "MISSION_001"
    }));
    assert_eq!(m["mission"]["currently_reserved_paise"], 75_000);
    assert_eq!(m["mission"]["reserved_quantity"], 1);

    let h2 = w.send(json!({
        "contract_version": WORKER_CONTRACT_VERSION,
        "request_id": "h-2",
        "op": "health"
    }));
    assert_eq!(
        h2["health"]["worker_instance_id"].as_str().unwrap(),
        instance_id
    );
}

#[test]
fn worker_fails_closed_in_production_without_valid_keys_and_rejects_fixture_keys() {
    let bin = env!("CARGO_BIN_EXE_payguard");
    let root = workspace_root();

    // 1. Missing required production keys -> non-zero exit.
    let missing = Command::new(bin)
        .args([
            "worker",
            "--provider-mode",
            "approve",
            "--workspace-root",
            root.to_str().unwrap(),
        ])
        .env("PAYGUARD_ENV", "production")
        .env_remove("PAYGUARD_AGENT_AUTH_KEY")
        .env_remove("PAYGUARD_APPROVAL_SIGNING_KEY")
        .env_remove("PAYGUARD_PERMIT_SIGNING_KEY")
        .env_remove("PAYGUARD_DATA_ENCRYPTION_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run payguard worker");
    assert!(!missing.status.success());
    let stderr_missing = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr_missing.contains("PAYGUARD_AGENT_AUTH_KEY"),
        "expected missing key diagnostic, got: {stderr_missing}"
    );

    // 2. Fixture/uniform keys ([0x22; 32], [0x33; 32]) rejected even in development mode.
    let fixture = Command::new(bin)
        .args([
            "worker",
            "--provider-mode",
            "approve",
            "--workspace-root",
            root.to_str().unwrap(),
        ])
        .env("PAYGUARD_ENV", "development")
        .env(
            "PAYGUARD_PERMIT_SIGNING_KEY",
            format!("fix-permit:v1:{}", "33".repeat(32)),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run payguard worker");
    assert!(!fixture.status.success());
    let stderr_fix = String::from_utf8_lossy(&fixture.stderr);
    assert!(
        stderr_fix.contains("forbidden weak or fixture key"),
        "expected fixture rejection diagnostic, got: {stderr_fix}"
    );

    // 3. Valid distinct OS-CSPRNG keys start cleanly in production mode.
    let mk_key = |prefix: &str| {
        let raw = payguard_core::generate_csprng_bytes::<32>().unwrap();
        let hex_str: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        format!("{prefix}:v1:{hex_str}")
    };
    let mut prod = Command::new(bin)
        .args([
            "worker",
            "--provider-mode",
            "approve",
            "--workspace-root",
            root.to_str().unwrap(),
        ])
        .env("PAYGUARD_ENV", "production")
        .env("PAYGUARD_AGENT_AUTH_KEY", mk_key("prod-agent"))
        .env("PAYGUARD_APPROVAL_SIGNING_KEY", mk_key("prod-approval"))
        .env("PAYGUARD_PERMIT_SIGNING_KEY", mk_key("prod-permit"))
        .env("PAYGUARD_DATA_ENCRYPTION_KEY", mk_key("prod-enc"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn prod worker");
    let mut stdin = prod.stdin.take().unwrap();
    let mut stdout = BufReader::new(prod.stdout.take().unwrap());
    stdin
        .write_all(br#"{"contract_version":"payguard.worker.v1","request_id":"hp","op":"health"}"#)
        .unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let parsed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(parsed["ok"], true);
    drop(stdin);
    let status = prod.wait().unwrap();
    assert!(status.success());
}
