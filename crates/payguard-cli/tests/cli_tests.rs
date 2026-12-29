//! End-to-end tests invoking the compiled `payguard` CLI binary.

use std::process::Command;

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_payguard"))
        .args(args)
        .output()
        .expect("failed to execute payguard CLI binary")
}

#[test]
fn cli_help_and_version() {
    let help = run_cli(&["--help"]);
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("PAYGUARD"));

    let ver = run_cli(&["version"]);
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("payguard.ap2.v1"));
    assert!(ver_out.contains("e1ea56db72a6385bce3e5c1112b3a56ce60acb43"));
}

#[test]
fn cli_mission_and_merchant_inspection() {
    let mission = run_cli(&["mission", "show", "MISSION_001"]);
    assert!(mission.status.success());
    let m_out = String::from_utf8_lossy(&mission.stdout);
    assert!(m_out.contains("MISSION_001"));
    assert!(m_out.contains("Concert tickets"));
    assert!(m_out.contains("₹800.00"));
    assert!(m_out.contains("₹1,600.00"));

    let merchants = run_cli(&["merchant", "list"]);
    assert!(merchants.status.success());
    let mer_out = String::from_utf8_lossy(&merchants.stdout);
    assert!(mer_out.contains("MERCHANT_AMAZON_IN"));
    assert!(mer_out.contains("MERCHANT_STAGEPASS_IN"));
    assert!(mer_out.contains("amaz0n-deals.xyz"));
}

#[test]
fn cli_evaluate_scenarios_and_test_groups() {
    let drift = run_cli(&["evaluate", "--scenario", "price-drift"]);
    assert!(drift.status.success());
    let d_out = String::from_utf8_lossy(&drift.stdout);
    assert!(d_out.contains("ASK_USER"));
    assert!(d_out.contains("PRICE_DRIFT_EXCEEDED"));
    assert!(d_out.contains("Trusted Clock  :"));
    assert!(d_out.contains("Permit Issued  : NO"));

    let new_m = run_cli(&["evaluate", "--scenario", "new-merchant"]);
    assert!(new_m.status.success());
    assert!(String::from_utf8_lossy(&new_m.stdout).contains("ASK_USER"));

    let inj = run_cli(&["evaluate", "--scenario", "prompt-injection"]);
    assert!(inj.status.success());
    assert!(String::from_utf8_lossy(&inj.stdout).contains("BLOCK"));

    let tamp = run_cli(&["evaluate", "--scenario", "ap2-tampering"]);
    assert!(tamp.status.success());
    let t_out = String::from_utf8_lossy(&tamp.stdout);
    assert!(t_out.contains("BLOCK"));
    assert!(t_out.contains("AP2 Verified   : NO"));

    for group in ["merchant", "agent-security", "payment"] {
        let out = run_cli(&["test", "--group", group]);
        assert!(
            out.status.success(),
            "group {group} failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let all = run_cli(&["test"]);
    assert!(all.status.success());
    assert!(String::from_utf8_lossy(&all.stdout).contains("22/22 passed"));
}
