//! Typed RiskCheck extension interface (Rule 10).
//!
//! An external risk verdict (e.g., Tazama v4.0.0) can escalate a decision
//! (`ALLOW -> ASK_USER -> BLOCK`) but must NEVER weaken or override a core `BLOCK`.
//! Errors, missing evidence, stale timestamps, and binding mismatches fail closed to `BLOCK`.

use serde::{Deserialize, Serialize};

use crate::domain::ReasonCode;
use crate::money::Currency;

/// Default maximum age (seconds) for an external risk evaluation relative to Rust's trusted clock.
pub const DEFAULT_EXTERNAL_RISK_MAX_AGE_SECS: i64 = 30;

/// Outcome returned by a pluggable risk evaluation provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskVerdict {
    Clear,
    AskUser(String),
    Block(String),
}

/// Read-only context supplied to a `RiskEvaluator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskContext<'a> {
    pub tx_id: &'a str,
    pub agent_id: &'a str,
    pub mission_id: &'a str,
    pub merchant_id: &'a str,
    pub payee_id: &'a str,
    pub amount_paise: u64,
    pub currency: &'a Currency,
    pub evaluation_unix_ts: i64,
}

/// Extension point for external risk/fraud engines.
pub trait RiskEvaluator: Send + Sync {
    fn evaluate(&self, ctx: &RiskContext<'_>) -> Result<RiskVerdict, String>;
}

/// Default Phase 1 no-op risk evaluator returning `RiskVerdict::Clear`.
#[derive(Debug, Default)]
pub struct DefaultClearRiskEvaluator;

impl RiskEvaluator for DefaultClearRiskEvaluator {
    fn evaluate(&self, _ctx: &RiskContext<'_>) -> Result<RiskVerdict, String> {
        Ok(RiskVerdict::Clear)
    }
}

/// Deterministic stub risk evaluator used for unit tests.
#[derive(Debug)]
pub struct StaticRiskEvaluator {
    pub outcome: Result<RiskVerdict, String>,
}

impl RiskEvaluator for StaticRiskEvaluator {
    fn evaluate(&self, _ctx: &RiskContext<'_>) -> Result<RiskVerdict, String> {
        self.outcome.clone()
    }
}

/// Mapped outcome produced by the gateway's Tazama v4.0.0 adapter.
///
/// Only `Clear` allows normal authorization to proceed. `AskUser` escalates `ALLOW -> ASK_USER`.
/// Every other variant fails closed to `BLOCK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExternalRiskVerdict {
    Clear,
    AskUser,
    Block,
    Unavailable,
    Timeout,
    Malformed,
    CorrelationMismatch,
    Replayed,
    Stale,
    CircuitOpen,
    UnknownOutcome,
}

fn default_max_age_secs() -> i64 {
    DEFAULT_EXTERNAL_RISK_MAX_AGE_SECS
}

/// Signed/correlated external risk evidence passed from the Go gateway into Rust.
///
/// Rust independently re-verifies every binding field (`tx_id`, `mission_id`, `merchant_id`,
/// `payee_id`, `amount_paise`, `currency`, and freshness against Rust's trusted host clock)
/// before honoring `ExternalRiskVerdict::Clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRiskEvidence {
    pub policy_version: String,
    pub tx_id: String,
    pub mission_id: String,
    pub merchant_id: String,
    pub payee_id: String,
    pub amount_paise: u64,
    pub currency: Currency,
    pub verdict: ExternalRiskVerdict,
    #[serde(default)]
    pub tazama_evaluation_id: Option<String>,
    #[serde(default)]
    pub tazama_msg_id: Option<String>,
    #[serde(default)]
    pub end_to_end_id: Option<String>,
    pub evaluated_at_unix_ts: i64,
    #[serde(default = "default_max_age_secs")]
    pub max_age_secs: i64,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Result of independently verifying and mapping external risk evidence inside Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedRiskOutcome {
    Clear,
    AskUser(String),
    Block(Vec<ReasonCode>, String),
}

/// `RiskEvaluator` implementation that validates externally supplied Tazama evidence
/// against the exact transaction context being authorized by Rust.
#[derive(Debug, Clone)]
pub struct VerifiedExternalRiskEvaluator {
    pub evidence: ExternalRiskEvidence,
}

impl VerifiedExternalRiskEvaluator {
    pub fn new(evidence: ExternalRiskEvidence) -> Self {
        Self { evidence }
    }

    /// Verify binding fields, freshness, and verdict, returning exact typed `ReasonCode`s.
    pub fn evaluate_typed(&self, ctx: &RiskContext<'_>) -> VerifiedRiskOutcome {
        let ev = &self.evidence;

        if ev.policy_version.trim().is_empty() {
            return VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaMalformedResult,
                ],
                "external risk evidence missing policy_version".to_string(),
            );
        }

        // Exact transaction identity and monetary binding check (defense-in-depth).
        if ev.tx_id != ctx.tx_id
            || ev.mission_id != ctx.mission_id
            || ev.merchant_id != ctx.merchant_id
            || ev.payee_id != ctx.payee_id
            || ev.amount_paise != ctx.amount_paise
            || &ev.currency != ctx.currency
        {
            return VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaCorrelationMismatch,
                ],
                "external risk evidence fields do not match transaction context".to_string(),
            );
        }

        // Enforce freshness relative to Rust's trusted host clock.
        let max_age = if ev.max_age_secs > 0 {
            ev.max_age_secs
        } else {
            DEFAULT_EXTERNAL_RISK_MAX_AGE_SECS
        };
        if ev.evaluated_at_unix_ts <= 0 {
            return VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaMalformedResult,
                ],
                "external risk evidence has invalid evaluated_at_unix_ts".to_string(),
            );
        }
        let age = ctx
            .evaluation_unix_ts
            .saturating_sub(ev.evaluated_at_unix_ts);
        // Allow small negative skew (up to 5s) for clock rounding, reject future-dated or stale evidence.
        if age < -5 || age > max_age {
            return VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaStaleResult,
                ],
                format!(
                    "external risk evidence outside freshness window (age={age}s, max={max_age}s)"
                ),
            );
        }

        let detail = ev.detail.clone().unwrap_or_default();

        match ev.verdict {
            ExternalRiskVerdict::Clear => {
                // Clear verdicts from external systems must carry a non-empty evaluation ID.
                if ev
                    .tazama_evaluation_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return VerifiedRiskOutcome::Block(
                        vec![
                            ReasonCode::RiskEvaluationFailed,
                            ReasonCode::TazamaMalformedResult,
                        ],
                        "CLEAR external risk evidence missing tazama_evaluation_id".to_string(),
                    );
                }
                VerifiedRiskOutcome::Clear
            }
            ExternalRiskVerdict::AskUser => VerifiedRiskOutcome::AskUser(if detail.is_empty() {
                "External risk engine requested user confirmation".to_string()
            } else {
                detail
            }),
            ExternalRiskVerdict::Block => {
                VerifiedRiskOutcome::Block(vec![ReasonCode::RiskCheckBlocked], detail)
            }
            ExternalRiskVerdict::Unavailable => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaUnavailable,
                ],
                detail,
            ),
            ExternalRiskVerdict::Timeout => VerifiedRiskOutcome::Block(
                vec![ReasonCode::RiskEvaluationFailed, ReasonCode::TazamaTimeout],
                detail,
            ),
            ExternalRiskVerdict::Malformed => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaMalformedResult,
                ],
                detail,
            ),
            ExternalRiskVerdict::CorrelationMismatch => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaCorrelationMismatch,
                ],
                detail,
            ),
            ExternalRiskVerdict::Replayed => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaReplayedResult,
                ],
                detail,
            ),
            ExternalRiskVerdict::Stale => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaStaleResult,
                ],
                detail,
            ),
            ExternalRiskVerdict::CircuitOpen => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaCircuitOpen,
                ],
                detail,
            ),
            ExternalRiskVerdict::UnknownOutcome => VerifiedRiskOutcome::Block(
                vec![
                    ReasonCode::RiskEvaluationFailed,
                    ReasonCode::TazamaMalformedResult,
                ],
                detail,
            ),
        }
    }
}

impl RiskEvaluator for VerifiedExternalRiskEvaluator {
    fn evaluate(&self, ctx: &RiskContext<'_>) -> Result<RiskVerdict, String> {
        match self.evaluate_typed(ctx) {
            VerifiedRiskOutcome::Clear => Ok(RiskVerdict::Clear),
            VerifiedRiskOutcome::AskUser(reason) => Ok(RiskVerdict::AskUser(reason)),
            VerifiedRiskOutcome::Block(codes, detail) => {
                if codes.contains(&ReasonCode::RiskCheckBlocked) && codes.len() == 1 {
                    Ok(RiskVerdict::Block(detail))
                } else {
                    Err(detail)
                }
            }
        }
    }
}
