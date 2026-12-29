//! Typed RiskCheck extension interface (Rule 10).
//!
//! No external risk engine (Tazama/Jube) is integrated in Phase 1.
//! An external risk verdict can escalate a decision (`ALLOW -> ASK_USER -> BLOCK`)
//! but must NEVER weaken or override a core `BLOCK`. Errors fail closed to `BLOCK`.

use crate::money::Currency;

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

/// Extension point for future risk/fraud engines.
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
