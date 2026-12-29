//! Rust <-> Python AP2 verification bridge and independent claim re-validator.
//!
//! Python returning `verified: true` is NEVER sufficient to authorize a payment.
//! Rust independently recomputes cryptographic digests, key fingerprints, mandate
//! version checks, expiry bounds, and exact claim equality against the transaction.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::ap2_contract::{
    Ap2FlowMode, Ap2VerificationRequest, Ap2VerificationResponse, AP2_CONTRACT_VERSION,
};
use crate::domain::{AuthorizationRequest, ReasonCode};
use crate::merchant::MerchantRecord;

const CHECKOUT_OPEN_VCT: &str = "mandate.checkout.open.1";
const CHECKOUT_CLOSED_VCT: &str = "mandate.checkout.1";
const PAYMENT_OPEN_VCT: &str = "mandate.payment.open.1";
const PAYMENT_CLOSED_VCT: &str = "mandate.payment.1";

/// Compute `base64url_nopad(sha256(data.as_bytes()))`, matching AP2 SDK `compute_sha256_b64url`.
pub fn sha256_b64url(data: &str) -> String {
    let digest = Sha256::digest(data.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Extract the leaf JWT of a single SD-JWT or `~~`-joined delegation chain and hash it,
/// matching `compute_sha256_b64url(MandateClient().get_closed_mandate_jwt(token))`.
pub fn compute_closed_mandate_leaf_hash(presentation_token: &str) -> String {
    let last_segment = presentation_token
        .rsplit("~~")
        .next()
        .unwrap_or(presentation_token);
    let leaf_jwt = last_segment.split('~').next().unwrap_or(last_segment);
    sha256_b64url(leaf_jwt)
}

/// Verified AP2 bindings extracted natively by Rust after cross-checking Python's response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAp2Bindings {
    pub closed_payment_leaf_hash: String,
    pub min_exp_unix_ts: Option<i64>,
}

/// Compute the deterministic EC P-256 public JWK fingerprint shared with Python.
///
/// Formula: `sha256_b64url("{crv}:{kty}:{x}:{y}")`.
/// Rejects non-EC P-256 keys or objects containing private key material (`d`).
pub fn canonical_ec_jwk_fingerprint(jwk: &serde_json::Value) -> Result<String, ReasonCode> {
    let obj = jwk.as_object().ok_or(ReasonCode::Ap2VerificationFailed)?;
    if obj.contains_key("d") {
        return Err(ReasonCode::Ap2VerificationFailed);
    }
    let kty = obj
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or(ReasonCode::Ap2VerificationFailed)?;
    let crv = obj
        .get("crv")
        .and_then(|v| v.as_str())
        .ok_or(ReasonCode::Ap2VerificationFailed)?;
    let x = obj
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or(ReasonCode::Ap2VerificationFailed)?;
    let y = obj
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or(ReasonCode::Ap2VerificationFailed)?;
    if kty != "EC" || crv != "P-256" || x.is_empty() || y.is_empty() {
        return Err(ReasonCode::Ap2VerificationFailed);
    }
    Ok(sha256_b64url(&format!("{crv}:{kty}:{x}:{y}")))
}

/// Abstraction over AP2 verification execution (subprocess in Phase 1, stub in unit tests).
pub trait Ap2Verifier: Send + Sync {
    fn verify(&self, request: &Ap2VerificationRequest) -> Result<Ap2VerificationResponse, String>;
}

/// Phase 1 local subprocess bridge invoking `python -m payguard_ap2.cli verify-stdin`.
#[derive(Debug, Clone)]
pub struct PythonSubprocessVerifier {
    python_bin: PathBuf,
    working_dir: Option<PathBuf>,
}

impl PythonSubprocessVerifier {
    pub fn new(python_bin: impl Into<PathBuf>, working_dir: Option<PathBuf>) -> Self {
        Self {
            python_bin: python_bin.into(),
            working_dir,
        }
    }

    /// Locate the workspace `.venv` Python executable or `PAYGUARD_PYTHON_BIN`.
    pub fn discover(workspace_root: &Path) -> Self {
        if let Ok(explicit) = std::env::var("PAYGUARD_PYTHON_BIN") {
            return Self::new(PathBuf::from(explicit), Some(workspace_root.to_path_buf()));
        }
        let win_venv = workspace_root
            .join(".venv")
            .join("Scripts")
            .join("python.exe");
        if win_venv.is_file() {
            return Self::new(win_venv, Some(workspace_root.to_path_buf()));
        }
        let unix_venv = workspace_root.join(".venv").join("bin").join("python");
        if unix_venv.is_file() {
            return Self::new(unix_venv, Some(workspace_root.to_path_buf()));
        }
        Self::new(PathBuf::from("python"), Some(workspace_root.to_path_buf()))
    }
}

impl Ap2Verifier for PythonSubprocessVerifier {
    fn verify(&self, request: &Ap2VerificationRequest) -> Result<Ap2VerificationResponse, String> {
        let payload = serde_json::to_vec(request)
            .map_err(|e| format!("failed to serialize AP2 request: {e}"))?;

        let mut cmd = Command::new(&self.python_bin);
        cmd.arg("-m")
            .arg("payguard_ap2.cli")
            .arg("verify-stdin")
            .env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = &self.working_dir {
            cmd.current_dir(dir);
        }

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn Python AP2 adapter ({:?}): {e}",
                self.python_bin
            )
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&payload)
                .map_err(|e| format!("failed to write AP2 request to stdin: {e}"))?;
        } else {
            return Err("Python AP2 adapter stdin pipe unavailable".to_string());
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on Python AP2 adapter: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Python AP2 adapter exited with {}: {}",
                output.status,
                stderr.trim()
            ));
        }

        let stdout_str = String::from_utf8(output.stdout)
            .map_err(|e| format!("Python AP2 adapter emitted invalid UTF-8: {e}"))?;

        serde_json::from_str::<Ap2VerificationResponse>(&stdout_str)
            .map_err(|e| format!("Python AP2 adapter response failed strict schema parse: {e}"))
    }
}

/// Deterministic stub verifier used to prove Rust does not blindly trust `verified: true`.
#[derive(Debug, Clone)]
pub struct StaticAp2Verifier {
    pub outcome: Result<Ap2VerificationResponse, String>,
}

impl Ap2Verifier for StaticAp2Verifier {
    fn verify(&self, _request: &Ap2VerificationRequest) -> Result<Ap2VerificationResponse, String> {
        self.outcome.clone()
    }
}

/// Independently re-validate Python's AP2 verification response and all transaction claims.
///
/// NOTE: Python performs AP2 cryptographic signature verification (ES256/SD-JWT/receipts).
/// Rust independently re-validates returned claims, SHA-256 digests (including the closed
/// payment mandate leaf hash), EC P-256 key fingerprints, expiry bounds against `trusted_now`,
/// and exact transaction bindings.
pub fn validate_ap2_response_and_claims(
    req: &AuthorizationRequest,
    ap2_req: &Ap2VerificationRequest,
    ap2_resp: &Ap2VerificationResponse,
    expected_agent_jwk: Option<&serde_json::Value>,
    merchant: &MerchantRecord,
    trusted_now: i64,
) -> Result<VerifiedAp2Bindings, Vec<ReasonCode>> {
    let mut errors = Vec::new();

    if trusted_now < 0 || ap2_req.evaluation_unix_ts != trusted_now {
        errors.push(ReasonCode::InvalidTrustedClock);
    }

    if ap2_resp.contract_version != AP2_CONTRACT_VERSION
        || ap2_req.contract_version != AP2_CONTRACT_VERSION
    {
        errors.push(ReasonCode::Ap2VerificationFailed);
    }
    if ap2_resp.request_id != ap2_req.request_id || ap2_resp.tx_id != req.tx_id {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }
    if ap2_req.tx_id != req.tx_id {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }
    if !ap2_resp.verified || !ap2_resp.error_codes.is_empty() {
        errors.push(ReasonCode::Ap2VerificationFailed);
        return Err(errors);
    }

    let Some(ev) = ap2_resp.extracted_evidence.as_ref() else {
        errors.push(ReasonCode::Ap2VerificationFailed);
        return Err(errors);
    };

    // 1. Independently recompute checkout_jwt SHA-256 hash inside Rust.
    let native_checkout_hash = sha256_b64url(&ap2_req.artifacts.checkout_jwt);
    if ev.computed_checkout_hash != native_checkout_hash
        || ev.closed_checkout_hash != native_checkout_hash
        || ev.payment_transaction_id != native_checkout_hash
        || req.checkout_hash != native_checkout_hash
    {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }

    // 1b. Independently recompute closed Payment Mandate leaf hash inside Rust.
    let native_leaf_hash =
        compute_closed_mandate_leaf_hash(&ap2_req.artifacts.payment_mandate_token);
    if ap2_req.artifacts.payment_mandate_token.is_empty()
        || ev.closed_payment_leaf_hash.is_empty()
        || ev.closed_payment_leaf_hash != native_leaf_hash
    {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }

    // 2. Enforce exact mandate VCT versions.
    if ev.checkout_mandate_vct != CHECKOUT_CLOSED_VCT
        || ev.payment_mandate_vct != PAYMENT_CLOSED_VCT
        || ev.flow_mode != ap2_req.flow_mode
    {
        errors.push(ReasonCode::Ap2VerificationFailed);
    }

    // 3. Enforce Autonomous delegation chain linkage and agent key binding natively.
    if ev.flow_mode == Ap2FlowMode::Autonomous {
        if ev.open_checkout_mandate_vct.as_deref() != Some(CHECKOUT_OPEN_VCT)
            || ev.open_payment_mandate_vct.as_deref() != Some(PAYMENT_OPEN_VCT)
        {
            errors.push(ReasonCode::Ap2VerificationFailed);
        }
        match (
            &ev.open_checkout_sd_hash,
            &ev.open_payment_conditional_tx_id,
        ) {
            (Some(chk_hash), Some(pay_ref)) if !chk_hash.is_empty() && chk_hash == pay_ref => {}
            _ => errors.push(ReasonCode::Ap2VerificationFailed),
        }
        match (expected_agent_jwk, &ev.bound_agent_jwk_thumbprint) {
            (Some(reg_jwk), Some(reported_fp)) => {
                match canonical_ec_jwk_fingerprint(reg_jwk) {
                    Ok(expected_fp) if &expected_fp == reported_fp => {}
                    _ => errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence),
                }
                // Also verify the caller did not swap expected_agent_public_jwk in ap2_req.
                match ap2_req.trusted_keys.expected_agent_public_jwk.as_ref() {
                    Some(req_jwk) => match (
                        canonical_ec_jwk_fingerprint(reg_jwk),
                        canonical_ec_jwk_fingerprint(req_jwk),
                    ) {
                        (Ok(a), Ok(b)) if a == b => {}
                        _ => errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence),
                    },
                    None => errors.push(ReasonCode::Ap2VerificationFailed),
                }
            }
            _ => errors.push(ReasonCode::Ap2VerificationFailed),
        }
    }

    // 4. Verify mandate timestamps deterministically in Rust against trusted_now.
    // JWT `exp` (RFC 7519) is exclusive: expired when `trusted_now >= exp`.
    if let Some(exp) = ev.min_exp_unix_ts {
        if trusted_now >= exp {
            errors.push(ReasonCode::Ap2VerificationFailed);
        }
    }
    if let Some(iat) = ev.max_iat_unix_ts {
        if iat > trusted_now {
            errors.push(ReasonCode::Ap2VerificationFailed);
        }
    }

    // 5. If receipt was supplied, it must be verified.
    if ap2_req.artifacts.receipt_jwt.is_some() && ev.receipt_verified != Some(true) {
        errors.push(ReasonCode::Ap2VerificationFailed);
    }

    // 6. Require a registered trusted merchant key and match it against ap2_req.
    // Fail closed if either the trusted merchant anchor or supplied key is missing.
    match (
        &merchant.public_jwk,
        ap2_req.trusted_keys.merchant_public_jwk.as_ref(),
    ) {
        (Some(reg_merchant_jwk), Some(supplied_jwk)) => match (
            canonical_ec_jwk_fingerprint(reg_merchant_jwk),
            canonical_ec_jwk_fingerprint(supplied_jwk),
        ) {
            (Ok(a), Ok(b)) if a == b => {}
            _ => errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence),
        },
        _ => errors.push(ReasonCode::Ap2VerificationFailed),
    }

    // 7. Cross-check all transaction claims against verified AP2 evidence.
    if ev.payment_amount_minor != req.price_breakdown.final_payable_paise
        || ev.checkout_total_minor != req.price_breakdown.final_payable_paise
        || ev.checkout_subtotal_minor != req.price_breakdown.items_subtotal_paise
    {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }
    if let Some(max_amt) = ev.open_payment_max_amount_minor {
        if ev.payment_amount_minor > max_amt {
            errors.push(ReasonCode::Ap2VerificationFailed);
        }
    }
    if ev.checkout_currency != req.currency.as_str() || ev.payment_currency != req.currency.as_str()
    {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }
    if let Some(open_curr) = &ev.open_payment_currency {
        if open_curr != req.currency.as_str() {
            errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
        }
    }
    if ev.checkout_merchant_id != req.merchant_id
        || ev.payment_payee_id != req.payee_id
        || ev.payment_payee_id != merchant.registered_payee_id
    {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    }

    // Verify line items match count, sku, quantity, and unit price exactly.
    if ev.checkout_line_items.len() != req.line_items.len() {
        errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
    } else {
        for (ev_item, req_item) in ev.checkout_line_items.iter().zip(req.line_items.iter()) {
            if ev_item.sku != req_item.item_id
                || ev_item.quantity != req_item.quantity
                || ev_item.unit_price_minor != req_item.unit_price_paise
            {
                errors.push(ReasonCode::AgentClaimMismatchWithVerifiedEvidence);
                break;
            }
        }
    }

    if errors.is_empty() {
        Ok(VerifiedAp2Bindings {
            closed_payment_leaf_hash: native_leaf_hash,
            min_exp_unix_ts: ev.min_exp_unix_ts,
        })
    } else {
        errors.sort_by_key(|c| format!("{c:?}"));
        errors.dedup();
        Err(errors)
    }
}
