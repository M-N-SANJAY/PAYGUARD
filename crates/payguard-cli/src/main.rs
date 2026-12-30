//! PAYGUARD Phase 1 CLI — first user-facing interface for deterministic authorization.

#![forbid(unsafe_code)]

mod worker;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use payguard_core::fixtures::{
    agent_001_credential, build_default_engine, build_named_scenario, build_runtime_engine,
    build_runtime_engine_with_python_ap2,
};
use payguard_core::money::format_minor_units;
use payguard_core::{
    format_utc_timestamp, run_all_security_tests, run_security_test_group, trusted_system_unix_ts,
    verify_vpeb_json, verify_vpeb_ndjson, AuthorizationRequest, AuthorizationResponse, CheckStatus,
    TestGroup, AP2_CONTRACT_VERSION,
};

#[derive(Parser)]
#[command(
    name = "payguard",
    about = "PAYGUARD — Deterministic authorization layer for AI-initiated payments (Phase 1 CLI)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Display PAYGUARD CLI version and AP2 adapter contract version.
    Version,

    /// Inspect configured Missions.
    Mission {
        #[command(subcommand)]
        action: MissionAction,
    },

    /// Inspect registered Merchants and decoupled history status.
    Merchant {
        #[command(subcommand)]
        action: MerchantAction,
    },

    /// Evaluate a payment authorization scenario or JSON request file.
    Evaluate {
        /// Built-in scenario name (e.g. price-drift, new-merchant, prompt-injection, ap2-tampering).
        #[arg(long, conflicts_with = "request_file")]
        scenario: Option<String>,

        /// Path to an AuthorizationRequest JSON file.
        #[arg(long, conflicts_with = "scenario")]
        request_file: Option<PathBuf>,

        /// Output machine-readable JSON instead of formatted terminal text.
        #[arg(long)]
        json: bool,
    },

    /// Run the executable 22-test security suite (Groups A, B, and C).
    Test {
        /// Restrict execution to a specific security test group.
        #[arg(long, value_enum)]
        group: Option<CliTestGroup>,

        /// Output machine-readable JSON results.
        #[arg(long)]
        json: bool,
    },

    /// Run a persistent NDJSON stdin/stdout authorization worker (Phase 2 gateway backend).
    Worker {
        /// Deterministic mode for the test-only simulated payment provider.
        #[arg(long, value_enum, default_value_t = worker::WorkerProviderMode::Approve)]
        provider_mode: worker::WorkerProviderMode,

        /// Optional workspace root override for locating AP2 fixtures and Python venv.
        #[arg(long)]
        workspace_root: Option<PathBuf>,

        /// Optional path to trusted_merchants.json containing public EC P-256 trust anchors.
        #[arg(long)]
        trusted_merchants_file: Option<PathBuf>,
    },

    /// Verify a portable PAYGUARD Verifiable Payment Evidence Bundle (JSON or NDJSON).
    Evidence {
        #[command(subcommand)]
        action: EvidenceAction,
    },
}

#[derive(Subcommand)]
enum EvidenceAction {
    /// Verify schema, RFC 8785 digest, AP2 artifact hashes, event chain, and optional signature.
    Verify {
        /// Path to a single VPEB JSON file or multi-record NDJSON file.
        file: PathBuf,

        /// Optional trusted Ed25519 public key (64-char hex) for signature verification.
        #[arg(long)]
        public_key: Option<String>,

        /// Output machine-readable JSON verification report(s).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MissionAction {
    /// Show detailed policy limits for a Mission.
    Show {
        /// Mission identifier (e.g. MISSION_001).
        mission_id: String,
    },
}

#[derive(Subcommand)]
enum MerchantAction {
    /// List registered merchant identities and historical payment status.
    List,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTestGroup {
    Merchant,
    AgentSecurity,
    Payment,
}

impl From<CliTestGroup> for TestGroup {
    fn from(value: CliTestGroup) -> Self {
        match value {
            CliTestGroup::Merchant => TestGroup::Merchant,
            CliTestGroup::AgentSecurity => TestGroup::AgentSecurity,
            CliTestGroup::Payment => TestGroup::Payment,
        }
    }
}

fn find_workspace_root() -> PathBuf {
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("fixtures").join("ap2").is_dir() {
            return cwd;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.join("fixtures").join("ap2").is_dir() {
                return ancestor.to_path_buf();
            }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn print_response(resp: &AuthorizationResponse, trusted_now: i64) {
    let permit_line = match &resp.permit {
        Some(p) => format!(
            "YES ({}, expires {})",
            p.permit_id,
            format_utc_timestamp(p.expires_at_unix_ts)
        ),
        None => "NO".to_string(),
    };
    let codes = resp
        .reason_codes
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let agent_display = resp
        .authenticated_agent_id
        .as_deref()
        .unwrap_or(&resp.claimed_agent_id);

    println!("============================================================");
    println!("PAYGUARD AUTHORIZATION RESULT");
    println!("============================================================");
    println!("Transaction ID : {}", resp.tx_id);
    println!("Agent ID       : {}", agent_display);
    println!("Mission ID     : {}", resp.mission_id);
    println!(
        "Trusted Clock  : {} ({trusted_now})",
        format_utc_timestamp(trusted_now)
    );
    println!(
        "Expected Amount: {}",
        format_minor_units(resp.expected_amount_paise, &resp.currency)
    );
    println!(
        "Requested Amt  : {}",
        format_minor_units(resp.requested_amount_paise, &resp.currency)
    );
    println!(
        "Merchant       : {} ({})",
        resp.merchant_id, resp.checkout_domain
    );
    println!("Payee ID       : {}", resp.payee_id);
    if let Some(ap2) = resp.ap2_verified {
        println!("AP2 Verified   : {}", if ap2 { "YES" } else { "NO" });
    }
    println!("Decision       : {}", resp.decision);
    println!("Reason Codes   : {}", codes);
    println!("Permit Issued  : {}", permit_line);
    println!("============================================================");
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let workspace_root = find_workspace_root();

    match cli.command {
        Commands::Version => {
            println!("PAYGUARD CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("AP2 Contract : {AP2_CONTRACT_VERSION}");
            println!("AP2 Commit   : e1ea56db72a6385bce3e5c1112b3a56ce60acb43 (spec v0.2)");
            ExitCode::SUCCESS
        }
        Commands::Mission {
            action: MissionAction::Show { mission_id },
        } => {
            let trusted_now = match trusted_system_unix_ts() {
                Ok(ts) => ts,
                Err(code) => {
                    eprintln!("Error: unable to obtain trusted UTC clock ({code})");
                    return ExitCode::from(1);
                }
            };
            let engine = build_runtime_engine(trusted_now);
            let Some(m) = engine.get_mission(&mission_id) else {
                eprintln!("Mission not found: {mission_id}");
                return ExitCode::from(1);
            };
            println!("Mission ID          : {}", m.mission_id);
            println!("Agent ID            : {}", m.agent_id);
            println!("Purpose             : {}", m.purpose);
            println!("Status              : {:?}", m.status);
            println!("Version             : {}", m.version);
            println!("Currency            : {}", m.currency);
            println!(
                "Max Item Price      : {}",
                format_minor_units(m.max_item_price_paise, &m.currency)
            );
            println!(
                "Max Total Budget    : {}",
                format_minor_units(m.max_total_expenditure_paise, &m.currency)
            );
            println!("Max Quantity / Tx   : {}", m.max_quantity_per_tx);
            println!("Max Cumulative Qty  : {}", m.max_cumulative_quantity);
            println!("Verified Only       : {}", m.verified_merchants_only);
            println!(
                "First-Time Approval : {}",
                m.first_time_merchant_requires_approval
            );
            println!(
                "Price Drift Limit   : {}.{:02}% ({} bps)",
                m.max_price_drift_bps / 100,
                m.max_price_drift_bps % 100,
                m.max_price_drift_bps
            );
            println!("Fee Policy          : {:?}", m.fee_policy);
            println!(
                "Validity Window     : {} .. {} ({} .. {}) [runtime demo window]",
                format_utc_timestamp(m.valid_from_unix_ts),
                format_utc_timestamp(m.valid_until_unix_ts),
                m.valid_from_unix_ts,
                m.valid_until_unix_ts
            );
            ExitCode::SUCCESS
        }
        Commands::Merchant {
            action: MerchantAction::List,
        } => {
            let engine = build_default_engine();
            println!(
                "{:<28} {:<24} {:<18} {:<10} {:<26}",
                "MERCHANT ID", "DOMAIN", "VERIFICATION", "PREV PAID", "REGISTERED PAYEE"
            );
            println!("{}", "-".repeat(108));
            for m in engine.merchants.list() {
                let prev = if engine.merchant_history.has_previously_paid(&m.merchant_id) {
                    "YES"
                } else {
                    "NO"
                };
                println!(
                    "{:<28} {:<24} {:<18} {:<10} {:<26}",
                    m.merchant_id,
                    m.canonical_domain,
                    format!("{:?}", m.verification_status),
                    prev,
                    m.registered_payee_id
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Evaluate {
            scenario,
            request_file,
            json,
        } => {
            let trusted_now = match trusted_system_unix_ts() {
                Ok(ts) => ts,
                Err(code) => {
                    eprintln!("Error: unable to obtain trusted UTC clock ({code})");
                    return ExitCode::from(1);
                }
            };
            let (cred, mut req) = if let Some(name) = scenario {
                match build_named_scenario(&name, &workspace_root) {
                    Ok(pair) => pair,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        return ExitCode::from(2);
                    }
                }
            } else if let Some(path) = request_file {
                let raw = match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("Failed to read '{}': {err}", path.display());
                        return ExitCode::from(2);
                    }
                };
                let parsed: AuthorizationRequest = match serde_json::from_str(&raw) {
                    Ok(r) => r,
                    Err(err) => {
                        eprintln!("Invalid AuthorizationRequest JSON: {err}");
                        return ExitCode::from(2);
                    }
                };
                (agent_001_credential(), parsed)
            } else {
                eprintln!("Error: provide either --scenario <NAME> or --request-file <PATH>");
                return ExitCode::from(2);
            };

            // Trusted clock boundary: always overwrite any untrusted timestamp from request/bundle.
            req.evaluation_unix_ts = Some(trusted_now);
            if let Some(ref mut ap2) = req.ap2_bundle {
                ap2.evaluation_unix_ts = trusted_now;
            }

            let mut engine = if req.ap2_bundle.is_some() {
                build_runtime_engine_with_python_ap2(&workspace_root, trusted_now)
            } else {
                build_runtime_engine(trusted_now)
            };
            let resp = engine.evaluate_at(&cred, &req, trusted_now);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).expect("response serializes")
                );
            } else {
                print_response(&resp, trusted_now);
            }
            ExitCode::SUCCESS
        }
        Commands::Test { group, json } => {
            let results = match group {
                Some(g) => run_security_test_group(g.into(), &workspace_root),
                None => run_all_security_tests(&workspace_root),
            };
            let total = results.len();
            let passed = results.iter().filter(|r| r.passed).count();
            let failed = total - passed;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).expect("results serialize")
                );
            } else {
                println!(
                    "{:<8} {:<15} {:<29} {:<6} ACTUAL",
                    "ID", "GROUP", "NAME", "STATUS"
                );
                println!("{}", "-".repeat(100));
                for r in &results {
                    let status = if r.passed { "PASS" } else { "FAIL" };
                    println!(
                        "{:<8} {:<15} {:<29} {:<6} {}",
                        r.id, r.group, r.name, status, r.actual
                    );
                }
                println!("{}", "-".repeat(100));
                println!("Summary: {passed}/{total} passed, {failed} failed");
            }

            if failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Commands::Worker {
            provider_mode,
            workspace_root,
            trusted_merchants_file,
        } => {
            let root = workspace_root.unwrap_or_else(find_workspace_root);
            worker::run_worker(root, provider_mode, trusted_merchants_file)
        }
        Commands::Evidence {
            action:
                EvidenceAction::Verify {
                    file,
                    public_key,
                    json,
                },
        } => {
            let raw = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("Error: failed to read '{}': {err}", file.display());
                    return ExitCode::from(2);
                }
            };
            let ext_is_ndjson = file
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("ndjson"))
                .unwrap_or(false);
            let trimmed = raw.trim();
            let non_empty_lines = trimmed.lines().filter(|l| !l.trim().is_empty()).count();
            let is_ndjson = ext_is_ndjson
                || (non_empty_lines > 1
                    && !trimmed.starts_with("{\n")
                    && !trimmed.starts_with("{\r\n"));

            let reports = if is_ndjson {
                verify_vpeb_ndjson(&raw, public_key.as_deref())
            } else {
                vec![verify_vpeb_json(&raw, public_key.as_deref())]
            };

            let all_valid = !reports.is_empty() && reports.iter().all(|r| r.valid);
            if json {
                if is_ndjson {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&reports).expect("reports serialize")
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&reports[0]).expect("report serialize")
                    );
                }
            } else {
                for (idx, r) in reports.iter().enumerate() {
                    println!("============================================================");
                    println!(
                        "VPEB VERIFICATION RECORD #{} — {}",
                        idx + 1,
                        if r.valid {
                            "INTEGRITY VALID"
                        } else {
                            "VERIFICATION FAILED"
                        }
                    );
                    println!("============================================================");
                    println!(
                        "Bundle ID    : {}",
                        r.bundle_id.as_deref().unwrap_or("(missing)")
                    );
                    println!(
                        "Permit / Tx  : {} / {}",
                        r.permit_id.as_deref().unwrap_or("none"),
                        r.tx_id.as_deref().unwrap_or("(missing)")
                    );
                    println!(
                        "Schema       : {}",
                        r.schema_version.as_deref().unwrap_or("(missing)")
                    );
                    println!(
                        "Signing      : {}",
                        r.signing_status.as_deref().unwrap_or("(unknown)")
                    );
                    println!(
                        "Completeness : {}",
                        r.completeness_status.as_deref().unwrap_or("(unknown)")
                    );
                    if !r.missing_artifacts.is_empty() {
                        println!("Missing      : {}", r.missing_artifacts.join(", "));
                    }
                    for c in &r.checks {
                        let status_lbl = match c.status {
                            CheckStatus::Pass => "PASS",
                            CheckStatus::Fail => "FAIL",
                            CheckStatus::NotPerformed => "NOT_PERFORMED",
                            CheckStatus::UnverifiedTrustAnchor => "UNVERIFIED_TRUST_ANCHOR",
                        };
                        println!("  [{:<23}] {:<24} {}", status_lbl, c.name, c.detail);
                    }
                    if !r.errors.is_empty() {
                        println!("Errors:");
                        for e in &r.errors {
                            println!("  - {e}");
                        }
                    }
                }
                let ok_count = reports.iter().filter(|r| r.valid).count();
                println!(
                    "Summary: {ok_count}/{} record(s) passed integrity checks.",
                    reports.len()
                );
            }

            if all_valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}
