//! Persistent NDJSON stdin/stdout Rust authorization worker for Phase 2.
//!
//! Keeps a single `AuthorizationEngine`, `SimulatedPaymentProvider`, and
//! `permits_by_tx` map alive across multiple gateway requests so budgets,
//! idempotency records, velocity windows, AP2 single-use consumption, and
//! permit lifecycle state persist for the lifetime of the worker process.
//!
//! Protocol rules:
//! - `stdout` carries strictly one compact JSON response per line.
//! - `stderr` carries diagnostics only; raw credentials are never logged.
//! - Every `Authorize` and `Dispatch` call uses a fresh `trusted_system_unix_ts()`.
//! - Hardcoded Phase 1 test agents are wiped at startup; agents must be explicitly
//!   registered via `register_agent` and independently authenticated by Rust HMAC.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::ValueEnum;
use payguard_core::fixtures::{
    load_trusted_merchant_keys_from_file, runtime_mission_001, standard_merchants, AGENT_001_ID,
    MERCHANT_AMAZON_IN,
};
use payguard_core::{
    trusted_system_unix_ts, AgentCredential, Ap2VerificationRequest, AuthoritativeEvalInput,
    AuthoritativeEvalOutput, AuthorizationEngine, AuthorizationPermit, AuthorizationRequest,
    AuthorizationResponse, Decision, ExecutionResult, MissionStatus, PermitState,
    PythonSubprocessVerifier, ReasonCode, RuntimeKeyConfig, RuntimeMode, SimulatedPaymentProvider,
    SimulatedProviderMode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const WORKER_CONTRACT_VERSION: &str = "payguard.worker.v1";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum WorkerProviderMode {
    Approve,
    Decline,
    Timeout,
}

impl From<WorkerProviderMode> for SimulatedProviderMode {
    fn from(mode: WorkerProviderMode) -> Self {
        match mode {
            WorkerProviderMode::Approve => SimulatedProviderMode::Approve,
            WorkerProviderMode::Decline => SimulatedProviderMode::DeclineInsufficientFunds,
            WorkerProviderMode::Timeout => SimulatedProviderMode::Timeout,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum WorkerRequest {
    Health {
        contract_version: String,
        request_id: String,
    },
    RegisterAgent {
        contract_version: String,
        request_id: String,
        agent_id: String,
        secret_token: String,
        #[serde(default)]
        ap2_public_jwk: Option<serde_json::Value>,
    },
    Authorize {
        contract_version: String,
        request_id: String,
        presenting_agent_id: String,
        secret_token: String,
        request: Box<AuthorizationRequest>,
    },
    Dispatch {
        contract_version: String,
        request_id: String,
        presenting_agent_id: String,
        secret_token: String,
        tx_id: String,
    },
    InspectMission {
        contract_version: String,
        request_id: String,
        mission_id: String,
    },
    EvaluateAuthoritative {
        contract_version: String,
        request_id: String,
        input: Box<AuthoritativeEvalInput>,
    },
    VerifyPermit {
        contract_version: String,
        request_id: String,
        permit: Box<AuthorizationPermit>,
        mission_status: MissionStatus,
        mission_current_version: u64,
        mission_digest_hex: String,
        mission_approved: bool,
        mission_valid_from: i64,
        mission_valid_until: i64,
    },
}

impl WorkerRequest {
    fn header(&self) -> (&str, &str) {
        match self {
            WorkerRequest::Health {
                contract_version,
                request_id,
            }
            | WorkerRequest::RegisterAgent {
                contract_version,
                request_id,
                ..
            }
            | WorkerRequest::Authorize {
                contract_version,
                request_id,
                ..
            }
            | WorkerRequest::Dispatch {
                contract_version,
                request_id,
                ..
            }
            | WorkerRequest::InspectMission {
                contract_version,
                request_id,
                ..
            }
            | WorkerRequest::EvaluateAuthoritative {
                contract_version,
                request_id,
                ..
            }
            | WorkerRequest::VerifyPermit {
                contract_version,
                request_id,
                ..
            } => (contract_version.as_str(), request_id.as_str()),
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkerResponse {
    contract_version: &'static str,
    request_id: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health: Option<WorkerHealthPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_registered: Option<AgentRegisteredPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<AuthorizationResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dispatch: Option<DispatchResponsePayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mission: Option<MissionInspectPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authoritative: Option<AuthoritativeEvalOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permit_verification: Option<PermitVerificationPayload>,
}

#[derive(Debug, Serialize)]
struct PermitVerificationPayload {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason_code: Option<ReasonCode>,
}

impl WorkerResponse {
    fn error(
        request_id: impl Into<String>,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            contract_version: WORKER_CONTRACT_VERSION,
            request_id: request_id.into(),
            ok: false,
            error_code: Some(code),
            error_message: Some(message.into()),
            health: None,
            agent_registered: None,
            authorization: None,
            dispatch: None,
            mission: None,
            authoritative: None,
            permit_verification: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkerHealthPayload {
    status: &'static str,
    pid: u32,
    worker_instance_id: String,
    started_at_unix_ts: i64,
    requests_processed: u64,
    provider_calls_received: u32,
}

#[derive(Debug, Serialize)]
struct AgentRegisteredPayload {
    agent_id: String,
}

#[derive(Debug, Serialize)]
struct DispatchResponsePayload {
    tx_id: String,
    outcome: &'static str,
    settlement_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    permit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason_code: Option<ReasonCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_prohibited: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permit_state: Option<PermitState>,
    provider_calls_received: u32,
}

#[derive(Debug, Serialize)]
struct MissionInspectPayload {
    mission_id: String,
    agent_id: String,
    status: MissionStatus,
    version: u64,
    currency: String,
    max_item_price_paise: u64,
    max_total_expenditure_paise: u64,
    max_quantity_per_tx: u32,
    max_cumulative_quantity: u32,
    valid_from_unix_ts: i64,
    valid_until_unix_ts: i64,
    previously_spent_paise: u64,
    currently_reserved_paise: u64,
    spent_quantity: u32,
    reserved_quantity: u32,
}

fn write_response(stdout: &mut impl Write, resp: &WorkerResponse) -> io::Result<()> {
    let line = serde_json::to_string(resp).map_err(io::Error::other)?;
    stdout.write_all(line.as_bytes())?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

pub fn run_worker(
    workspace_root: PathBuf,
    provider_mode: WorkerProviderMode,
    trusted_merchants_file: Option<PathBuf>,
) -> ExitCode {
    let started_at_unix_ts = match trusted_system_unix_ts() {
        Ok(ts) => ts,
        Err(code) => {
            eprintln!("payguard-worker: failed to obtain trusted UTC clock ({code})");
            return ExitCode::from(1);
        }
    };

    let key_cfg = match RuntimeKeyConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("payguard-worker: FATAL cryptographic key configuration error: {err}");
            return ExitCode::from(1);
        }
    };
    let runtime_mode = key_cfg.mode;
    let agent_key_id = key_cfg.agent_auth_keys.active().key_id.clone();
    let permit_key_id = key_cfg.permit_signing_keys.active().key_id.clone();

    // Runtime engine uses validated CSPRNG/env-loaded keys and ZERO hardcoded secrets or test users/agents.
    let mut engine = AuthorizationEngine::new_runtime(key_cfg).with_ap2_verifier(Box::new(
        PythonSubprocessVerifier::discover(&workspace_root),
    ));

    // Load merchant identity catalog (history kept strictly decoupled).
    for (merchant, previously_paid) in standard_merchants() {
        if previously_paid {
            engine
                .merchant_history
                .mark_previously_paid(&merchant.merchant_id);
        }
        engine.merchants.insert(merchant);
    }

    // Explicitly configured trusted merchants file (flag or env var) MUST load cleanly or fail startup.
    let mut merchant_anchor_loaded = false;
    let explicit_merchants_path = trusted_merchants_file.or_else(|| {
        std::env::var("PAYGUARD_TRUSTED_MERCHANTS_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    if let Some(path) = explicit_merchants_path {
        match load_trusted_merchant_keys_from_file(&mut engine, &path) {
            Ok(count) => {
                merchant_anchor_loaded = count > 0;
                eprintln!(
                    "payguard-worker: loaded {count} trusted merchant public key(s) from '{}'",
                    path.display()
                );
            }
            Err(err) => {
                eprintln!("payguard-worker: FATAL {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        for rel in [
            std::path::Path::new("config").join("trusted_merchants.json"),
            std::path::Path::new("packaging")
                .join("config")
                .join("trusted_merchants.json"),
        ] {
            let candidate = workspace_root.join(rel);
            if candidate.is_file() {
                match load_trusted_merchant_keys_from_file(&mut engine, &candidate) {
                    Ok(count) => {
                        merchant_anchor_loaded = count > 0;
                        eprintln!(
                            "payguard-worker: loaded {count} trusted merchant public key(s) from '{}'",
                            candidate.display()
                        );
                    }
                    Err(err) => {
                        eprintln!("payguard-worker: FATAL {err}");
                        return ExitCode::from(1);
                    }
                }
                break;
            }
        }
    }

    // Development-only demo mission & optional synthetic public AP2 JWK lookup.
    // Never loaded in Production mode; never loads hardcoded signing keys or credentials.
    let mut default_agent_001_jwk = None;
    if runtime_mode != RuntimeMode::Production {
        engine.register_mission(runtime_mission_001(started_at_unix_ts));
        let valid_auto_path = workspace_root
            .join("fixtures")
            .join("ap2")
            .join("valid_autonomous_bundle.json");
        if let Ok(raw) = std::fs::read_to_string(valid_auto_path) {
            if let Ok(bundle) = serde_json::from_str::<Ap2VerificationRequest>(&raw) {
                default_agent_001_jwk = bundle.trusted_keys.expected_agent_public_jwk;
                if !merchant_anchor_loaded {
                    if let Some(merchant_jwk) = bundle.trusted_keys.merchant_public_jwk {
                        if let Some(mut merchant) =
                            engine.merchants.get(MERCHANT_AMAZON_IN).cloned()
                        {
                            merchant.public_jwk = Some(merchant_jwk);
                            engine.merchants.insert(merchant);
                        }
                    }
                }
            }
        }
    }

    let mut provider = SimulatedPaymentProvider::new(provider_mode.into());
    let mut permits_by_tx: HashMap<String, AuthorizationPermit> = HashMap::new();
    let worker_instance_id = format!("WRK_{}", Uuid::new_v4().simple());
    let mut requests_processed: u64 = 0;

    eprintln!(
        "payguard-worker: started mode={runtime_mode:?} instance={worker_instance_id} agent_key_id={agent_key_id} permit_key_id={permit_key_id} provider_mode={provider_mode:?} contract={WORKER_CONTRACT_VERSION}"
    );

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                eprintln!("payguard-worker: stdin read error: {err}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let req: WorkerRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(err) => {
                let resp = WorkerResponse::error(
                    "",
                    "MALFORMED_REQUEST",
                    format!("invalid worker request JSON: {err}"),
                );
                if write_response(&mut out_lock, &resp).is_err() {
                    break;
                }
                continue;
            }
        };

        let (contract_version, request_id) = req.header();
        if contract_version != WORKER_CONTRACT_VERSION {
            let resp = WorkerResponse::error(
                request_id,
                "UNSUPPORTED_CONTRACT_VERSION",
                format!("expected '{WORKER_CONTRACT_VERSION}', got '{contract_version}'"),
            );
            if write_response(&mut out_lock, &resp).is_err() {
                break;
            }
            continue;
        }
        if request_id.trim().is_empty() {
            let resp = WorkerResponse::error(
                "",
                "INVALID_REQUEST_ID",
                "request_id must be a non-empty string",
            );
            if write_response(&mut out_lock, &resp).is_err() {
                break;
            }
            continue;
        }

        let resp = match req {
            WorkerRequest::Health { request_id, .. } => {
                requests_processed = requests_processed.saturating_add(1);
                WorkerResponse {
                    contract_version: WORKER_CONTRACT_VERSION,
                    request_id,
                    ok: true,
                    error_code: None,
                    error_message: None,
                    health: Some(WorkerHealthPayload {
                        status: "ok",
                        pid: std::process::id(),
                        worker_instance_id: worker_instance_id.clone(),
                        started_at_unix_ts,
                        requests_processed,
                        provider_calls_received: provider.calls_received,
                    }),
                    agent_registered: None,
                    authorization: None,
                    dispatch: None,
                    mission: None,
                    authoritative: None,
                    permit_verification: None,
                }
            }
            WorkerRequest::RegisterAgent {
                request_id,
                agent_id,
                secret_token,
                ap2_public_jwk,
                ..
            } => {
                if agent_id.trim().is_empty() || secret_token.trim().is_empty() {
                    WorkerResponse::error(
                        request_id,
                        "INVALID_AGENT_REGISTRATION",
                        "agent_id and secret_token must be non-empty",
                    )
                } else {
                    let effective_jwk = ap2_public_jwk.or_else(|| {
                        if agent_id == AGENT_001_ID {
                            default_agent_001_jwk.clone()
                        } else {
                            None
                        }
                    });
                    engine
                        .agents
                        .register_agent(&agent_id, &secret_token, effective_jwk);
                    requests_processed = requests_processed.saturating_add(1);
                    eprintln!("payguard-worker: registered agent_id={agent_id}");
                    WorkerResponse {
                        contract_version: WORKER_CONTRACT_VERSION,
                        request_id,
                        ok: true,
                        error_code: None,
                        error_message: None,
                        health: None,
                        agent_registered: Some(AgentRegisteredPayload { agent_id }),
                        authorization: None,
                        dispatch: None,
                        mission: None,
                        authoritative: None,
                        permit_verification: None,
                    }
                }
            }
            WorkerRequest::Authorize {
                request_id,
                presenting_agent_id,
                secret_token,
                mut request,
                ..
            } => match trusted_system_unix_ts() {
                Err(code) => WorkerResponse::error(
                    request_id,
                    "INVALID_TRUSTED_CLOCK",
                    format!("unable to read trusted host clock: {code}"),
                ),
                Ok(trusted_now) => {
                    // Never accept caller-supplied evaluation time; clear defensively so
                    // idempotency fingerprinting cannot depend on untrusted clock fields.
                    request.evaluation_unix_ts = None;

                    let cred = AgentCredential {
                        presenting_id: presenting_agent_id,
                        secret_token,
                    };
                    let auth_resp = engine.evaluate_at(&cred, &request, trusted_now);
                    if auth_resp.decision == Decision::Allow {
                        if let Some(ref permit) = auth_resp.permit {
                            permits_by_tx
                                .entry(permit.tx_id.clone())
                                .or_insert_with(|| permit.clone());
                        }
                    }
                    requests_processed = requests_processed.saturating_add(1);
                    WorkerResponse {
                        contract_version: WORKER_CONTRACT_VERSION,
                        request_id,
                        ok: true,
                        error_code: None,
                        error_message: None,
                        health: None,
                        agent_registered: None,
                        authorization: Some(auth_resp),
                        dispatch: None,
                        mission: None,
                        authoritative: None,
                        permit_verification: None,
                    }
                }
            },
            WorkerRequest::Dispatch {
                request_id,
                presenting_agent_id,
                secret_token,
                tx_id,
                ..
            } => match trusted_system_unix_ts() {
                Err(code) => WorkerResponse::error(
                    request_id,
                    "INVALID_TRUSTED_CLOCK",
                    format!("unable to read trusted host clock: {code}"),
                ),
                Ok(trusted_now) => {
                    let cred = AgentCredential {
                        presenting_id: presenting_agent_id,
                        secret_token,
                    };
                    let payload = match engine.agents.authenticate(&cred) {
                        None => DispatchResponsePayload {
                            tx_id,
                            outcome: "BLOCKED",
                            settlement_status: "NOT_DISPATCHED",
                            permit_id: None,
                            provider_ref: None,
                            provider_code: None,
                            reason_code: Some(ReasonCode::AgentAuthenticationFailed),
                            retry_prohibited: None,
                            permit_state: None,
                            provider_calls_received: provider.calls_received,
                        },
                        Some(auth_record) => {
                            let auth_agent_id = auth_record.agent_id.clone();
                            match permits_by_tx.get(&tx_id).cloned() {
                                None => DispatchResponsePayload {
                                    tx_id,
                                    outcome: "BLOCKED",
                                    settlement_status: "NOT_DISPATCHED",
                                    permit_id: None,
                                    provider_ref: None,
                                    provider_code: None,
                                    reason_code: Some(ReasonCode::PermitNotFound),
                                    retry_prohibited: None,
                                    permit_state: None,
                                    provider_calls_received: provider.calls_received,
                                },
                                Some(permit) if permit.agent_id != auth_agent_id => {
                                    DispatchResponsePayload {
                                        tx_id,
                                        outcome: "BLOCKED",
                                        settlement_status: "NOT_DISPATCHED",
                                        permit_id: Some(permit.permit_id),
                                        provider_ref: None,
                                        provider_code: None,
                                        reason_code: Some(ReasonCode::AgentIdentitySpoofing),
                                        retry_prohibited: None,
                                        permit_state: None,
                                        provider_calls_received: provider.calls_received,
                                    }
                                }
                                Some(permit) => {
                                    let exec = engine.dispatch_to_provider(
                                        &permit,
                                        trusted_now,
                                        &mut provider,
                                    );
                                    let permit_state = engine.get_permit_state(&permit.permit_id);
                                    match exec {
                                        ExecutionResult::ProviderAuthorized {
                                            permit_id,
                                            provider_ref,
                                        } => DispatchResponsePayload {
                                            tx_id,
                                            outcome: "PROVIDER_AUTHORIZED",
                                            settlement_status:
                                                "AUTHORIZED_AT_PROVIDER_NOT_CAPTURED",
                                            permit_id: Some(permit_id),
                                            provider_ref: Some(provider_ref),
                                            provider_code: None,
                                            reason_code: None,
                                            retry_prohibited: Some(false),
                                            permit_state,
                                            provider_calls_received: provider.calls_received,
                                        },
                                        ExecutionResult::Captured { permit_id, .. } => {
                                            DispatchResponsePayload {
                                                tx_id,
                                                outcome: "CAPTURED",
                                                settlement_status: "CAPTURED",
                                                permit_id: Some(permit_id),
                                                provider_ref: None,
                                                provider_code: None,
                                                reason_code: None,
                                                retry_prohibited: Some(true),
                                                permit_state,
                                                provider_calls_received: provider.calls_received,
                                            }
                                        }
                                        ExecutionResult::ProviderFailure {
                                            permit_id,
                                            provider_code,
                                            reason_code,
                                        } => DispatchResponsePayload {
                                            tx_id,
                                            outcome: "PROVIDER_FAILURE",
                                            settlement_status: "DECLINED",
                                            permit_id: Some(permit_id),
                                            provider_ref: None,
                                            provider_code: Some(provider_code),
                                            reason_code: Some(reason_code),
                                            retry_prohibited: Some(false),
                                            permit_state,
                                            provider_calls_received: provider.calls_received,
                                        },
                                        ExecutionResult::Unknown {
                                            permit_id,
                                            reason_code,
                                            retry_prohibited,
                                        } => DispatchResponsePayload {
                                            tx_id,
                                            outcome: "UNKNOWN",
                                            settlement_status: "UNKNOWN_IN_DOUBT",
                                            permit_id: Some(permit_id),
                                            provider_ref: None,
                                            provider_code: None,
                                            reason_code: Some(reason_code),
                                            retry_prohibited: Some(retry_prohibited),
                                            permit_state,
                                            provider_calls_received: provider.calls_received,
                                        },
                                        ExecutionResult::Blocked { reason_code } => {
                                            DispatchResponsePayload {
                                                tx_id,
                                                outcome: "BLOCKED",
                                                settlement_status: "NOT_DISPATCHED",
                                                permit_id: Some(permit.permit_id),
                                                provider_ref: None,
                                                provider_code: None,
                                                reason_code: Some(reason_code),
                                                retry_prohibited: None,
                                                permit_state,
                                                provider_calls_received: provider.calls_received,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    };
                    requests_processed = requests_processed.saturating_add(1);
                    WorkerResponse {
                        contract_version: WORKER_CONTRACT_VERSION,
                        request_id,
                        ok: true,
                        error_code: None,
                        error_message: None,
                        health: None,
                        agent_registered: None,
                        authorization: None,
                        dispatch: Some(payload),
                        mission: None,
                        authoritative: None,
                        permit_verification: None,
                    }
                }
            },
            WorkerRequest::InspectMission {
                request_id,
                mission_id,
                ..
            } => {
                let Some(m) = engine.get_mission(&mission_id) else {
                    let resp = WorkerResponse::error(
                        request_id,
                        "MISSION_NOT_FOUND",
                        format!("mission '{mission_id}' not found"),
                    );
                    if write_response(&mut out_lock, &resp).is_err() {
                        break;
                    }
                    continue;
                };
                let ledger = engine.get_spend_ledger(&mission_id);
                requests_processed = requests_processed.saturating_add(1);
                WorkerResponse {
                    contract_version: WORKER_CONTRACT_VERSION,
                    request_id,
                    ok: true,
                    error_code: None,
                    error_message: None,
                    health: None,
                    agent_registered: None,
                    authorization: None,
                    dispatch: None,
                    mission: Some(MissionInspectPayload {
                        mission_id: m.mission_id.clone(),
                        agent_id: m.agent_id.clone(),
                        status: m.status,
                        version: m.version,
                        currency: m.currency.as_str().to_string(),
                        max_item_price_paise: m.max_item_price_paise,
                        max_total_expenditure_paise: m.max_total_expenditure_paise,
                        max_quantity_per_tx: m.max_quantity_per_tx,
                        max_cumulative_quantity: m.max_cumulative_quantity,
                        valid_from_unix_ts: m.valid_from_unix_ts,
                        valid_until_unix_ts: m.valid_until_unix_ts,
                        previously_spent_paise: ledger.previously_spent_paise,
                        currently_reserved_paise: ledger.currently_reserved_paise,
                        spent_quantity: ledger.spent_quantity,
                        reserved_quantity: ledger.reserved_quantity,
                    }),
                    authoritative: None,
                    permit_verification: None,
                }
            }
            WorkerRequest::EvaluateAuthoritative {
                request_id,
                mut input,
                ..
            } => match trusted_system_unix_ts() {
                Err(code) => WorkerResponse::error(
                    request_id,
                    "INVALID_TRUSTED_CLOCK",
                    format!("unable to read trusted host clock: {code}"),
                ),
                Ok(trusted_now) => {
                    input.request.evaluation_unix_ts = None;
                    let output = engine.evaluate_authoritative(&input, trusted_now);
                    requests_processed = requests_processed.saturating_add(1);
                    WorkerResponse {
                        contract_version: WORKER_CONTRACT_VERSION,
                        request_id,
                        ok: true,
                        error_code: None,
                        error_message: None,
                        health: None,
                        agent_registered: None,
                        authorization: None,
                        dispatch: None,
                        mission: None,
                        authoritative: Some(output),
                        permit_verification: None,
                    }
                }
            },
            WorkerRequest::VerifyPermit {
                request_id,
                permit,
                mission_status,
                mission_current_version,
                mission_digest_hex,
                mission_approved,
                mission_valid_from,
                mission_valid_until,
                ..
            } => match trusted_system_unix_ts() {
                Err(code) => WorkerResponse::error(
                    request_id,
                    "INVALID_TRUSTED_CLOCK",
                    format!("unable to read trusted host clock: {code}"),
                ),
                Ok(trusted_now) => {
                    let result = engine.verify_authoritative_permit(
                        &permit,
                        mission_status,
                        mission_current_version,
                        &mission_digest_hex,
                        mission_approved,
                        mission_valid_from,
                        mission_valid_until,
                        trusted_now,
                    );
                    requests_processed = requests_processed.saturating_add(1);
                    let pv = match result {
                        Ok(()) => PermitVerificationPayload {
                            valid: true,
                            reason_code: None,
                        },
                        Err(code) => PermitVerificationPayload {
                            valid: false,
                            reason_code: Some(code),
                        },
                    };
                    WorkerResponse {
                        contract_version: WORKER_CONTRACT_VERSION,
                        request_id,
                        ok: true,
                        error_code: None,
                        error_message: None,
                        health: None,
                        agent_registered: None,
                        authorization: None,
                        dispatch: None,
                        mission: None,
                        authoritative: None,
                        permit_verification: Some(pv),
                    }
                }
            },
        };

        if write_response(&mut out_lock, &resp).is_err() {
            eprintln!("payguard-worker: stdout write error; shutting down");
            break;
        }
    }

    eprintln!("payguard-worker: exiting instance={worker_instance_id}");
    ExitCode::SUCCESS
}
