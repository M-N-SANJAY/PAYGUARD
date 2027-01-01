//! Test-only permit execution guard and simulated payment provider (Group C tests).
//!
//! IMPORTANT: This is NOT a real payment gateway or UPI/card integration.
//! It exists strictly to test permit expiry, capture-before-authorization, reused
//! capture, insufficient funds vs policy blocks, timeout UNKNOWN states, and
//! mission revocation races deterministically.

use serde::{Deserialize, Serialize};

use crate::domain::ReasonCode;

/// State machine for an issued `AuthorizationPermit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermitState {
    Issued,
    SentToProvider,
    AuthorizedAtProvider,
    CapturePending,
    Captured,
    ProviderDeclined,
    UnknownInDoubt,
    AbortedOnRevocation,
    Expired,
}

/// Deterministic behavior mode for the test-only simulated payment provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimulatedProviderMode {
    Approve,
    DeclineInsufficientFunds,
    Timeout,
    PanicAfterReceiving,
}

/// Simulated bank / PSP response used only in Group C tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedProviderOutcome {
    Approved { provider_ref: String },
    Declined { code: String, message: String },
    TimedOut,
}

/// Test-only mock payment provider recording dispatch count to verify no post-revocation sends.
#[derive(Debug, Clone)]
pub struct SimulatedPaymentProvider {
    pub mode: SimulatedProviderMode,
    pub calls_received: u32,
}

impl SimulatedPaymentProvider {
    pub fn new(mode: SimulatedProviderMode) -> Self {
        Self {
            mode,
            calls_received: 0,
        }
    }

    pub fn authorize(&mut self, permit_id: &str) -> SimulatedProviderOutcome {
        self.calls_received += 1;
        match self.mode {
            SimulatedProviderMode::Approve => SimulatedProviderOutcome::Approved {
                provider_ref: format!("SIM_REF_{permit_id}"),
            },
            SimulatedProviderMode::DeclineInsufficientFunds => SimulatedProviderOutcome::Declined {
                code: "INSUFFICIENT_FUNDS".to_string(),
                message: "Simulated bank account has insufficient balance".to_string(),
            },
            SimulatedProviderMode::Timeout => SimulatedProviderOutcome::TimedOut,
            SimulatedProviderMode::PanicAfterReceiving => {
                panic!("simulated interruption after provider received permit {permit_id}");
            }
        }
    }
}

/// Outcome of attempting dispatch or capture through `AuthorizationEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionResult {
    ProviderAuthorized {
        permit_id: String,
        provider_ref: String,
    },
    Captured {
        permit_id: String,
        amount_paise: u64,
    },
    ProviderFailure {
        permit_id: String,
        provider_code: String,
        reason_code: ReasonCode,
    },
    Unknown {
        permit_id: String,
        reason_code: ReasonCode,
        retry_prohibited: bool,
    },
    Blocked {
        reason_code: ReasonCode,
    },
}
