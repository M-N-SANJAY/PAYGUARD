//! Agent credential authentication, principal separation, and bound user approvals.
//!
//! All secret token comparisons use constant-time HMAC tag comparison (`subtle::ConstantTimeEq`).
//! Only a verified `HumanUserCredential` can issue approvals or modify Mission permissions.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::domain::ReasonCode;
use crate::money::Currency;

type HmacSha256 = Hmac<Sha256>;

/// Distinguishes human approver principals from untrusted AI agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalRole {
    HumanUser,
    Agent,
}

/// Credential presented by an agent submitting authorization requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCredential {
    pub presenting_id: String,
    pub secret_token: String,
}

/// Credential required for privileged human-only actions (approvals, mission mutations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanUserCredential {
    pub role: PrincipalRole,
    pub user_id: String,
    pub secret_token: String,
}

/// Registered agent entry stored inside PAYGUARD's agent registry.
#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub agent_id: String,
    token_hmac_hex: String,
    pub ap2_public_jwk: Option<serde_json::Value>,
}

/// Registry holding registered agents and constant-time credential verification.
#[derive(Debug, Clone)]
pub struct AgentRegistry {
    auth_key: [u8; 32],
    agents: BTreeMap<String, AgentRecord>,
}

impl AgentRegistry {
    pub fn new(auth_key: [u8; 32]) -> Self {
        Self {
            auth_key,
            agents: BTreeMap::new(),
        }
    }

    pub fn register_agent(
        &mut self,
        agent_id: impl Into<String>,
        secret_token: &str,
        ap2_public_jwk: Option<serde_json::Value>,
    ) {
        let id = agent_id.into();
        let tag = compute_hmac_hex(&self.auth_key, &format!("agent:{id}:{secret_token}"));
        self.agents.insert(
            id.clone(),
            AgentRecord {
                agent_id: id,
                token_hmac_hex: tag,
                ap2_public_jwk,
            },
        );
    }

    pub fn authenticate(&self, cred: &AgentCredential) -> Option<&AgentRecord> {
        let record = self.agents.get(&cred.presenting_id)?;
        let presented_tag = compute_hmac_hex(
            &self.auth_key,
            &format!("agent:{}:{}", cred.presenting_id, cred.secret_token),
        );
        if bool::from(
            presented_tag
                .as_bytes()
                .ct_eq(record.token_hmac_hex.as_bytes()),
        ) {
            Some(record)
        } else {
            None
        }
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentRecord> {
        self.agents.get(agent_id)
    }
}

/// User approval record strictly bound to a single transaction's exact parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserApprovalRecord {
    pub approval_token_id: String,
    pub mission_id: String,
    pub tx_id: String,
    pub checkout_hash: String,
    pub merchant_id: String,
    pub payee_id: String,
    pub amount_paise: u64,
    pub currency: Currency,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
    pub consumed: bool,
    pub hmac_tag_hex: String,
}

/// Parameters required to bind a human approval to an exact checkout transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBindingParams {
    pub approval_token_id: String,
    pub mission_id: String,
    pub tx_id: String,
    pub checkout_hash: String,
    pub merchant_id: String,
    pub payee_id: String,
    pub amount_paise: u64,
    pub currency: Currency,
    pub issued_at_unix_ts: i64,
    pub expires_at_unix_ts: i64,
}

/// Registry issuing, validating, and consuming single-use human user approvals.
#[derive(Debug, Clone)]
pub struct ApprovalRegistry {
    signing_key: [u8; 32],
    human_user_id: String,
    human_token_hmac_hex: String,
    approvals: BTreeMap<String, UserApprovalRecord>,
}

impl ApprovalRegistry {
    pub fn new(
        signing_key: [u8; 32],
        human_user_id: impl Into<String>,
        human_secret_token: &str,
    ) -> Self {
        let uid = human_user_id.into();
        let human_token_hmac_hex =
            compute_hmac_hex(&signing_key, &format!("human:{uid}:{human_secret_token}"));
        Self {
            signing_key,
            human_user_id: uid,
            human_token_hmac_hex,
            approvals: BTreeMap::new(),
        }
    }

    /// Authenticate that the caller is the authorized human user (never an AI agent).
    pub fn verify_human_approver(&self, cred: &HumanUserCredential) -> Result<(), ReasonCode> {
        if cred.role != PrincipalRole::HumanUser {
            return Err(ReasonCode::UnauthorizedApprover);
        }
        if cred.user_id != self.human_user_id {
            return Err(ReasonCode::UnauthorizedApprover);
        }
        let presented = compute_hmac_hex(
            &self.signing_key,
            &format!("human:{}:{}", cred.user_id, cred.secret_token),
        );
        if bool::from(
            presented
                .as_bytes()
                .ct_eq(self.human_token_hmac_hex.as_bytes()),
        ) {
            Ok(())
        } else {
            Err(ReasonCode::UnauthorizedApprover)
        }
    }

    /// Issue a single-use approval bound to one exact transaction. Fails closed for agents.
    pub fn issue_user_approval(
        &mut self,
        approver: &HumanUserCredential,
        params: ApprovalBindingParams,
    ) -> Result<String, ReasonCode> {
        self.verify_human_approver(approver)?;

        let canonical = canonical_approval_payload(&params);
        let hmac_tag_hex = compute_hmac_hex(&self.signing_key, &canonical);
        let token_id = params.approval_token_id.clone();

        self.approvals.insert(
            token_id.clone(),
            UserApprovalRecord {
                approval_token_id: params.approval_token_id,
                mission_id: params.mission_id,
                tx_id: params.tx_id,
                checkout_hash: params.checkout_hash,
                merchant_id: params.merchant_id,
                payee_id: params.payee_id,
                amount_paise: params.amount_paise,
                currency: params.currency,
                issued_at_unix_ts: params.issued_at_unix_ts,
                expires_at_unix_ts: params.expires_at_unix_ts,
                consumed: false,
                hmac_tag_hex,
            },
        );
        Ok(token_id)
    }

    /// Validate a presented approval token against exact transaction parameters without consuming.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_approval(
        &self,
        token_id: &str,
        mission_id: &str,
        tx_id: &str,
        checkout_hash: &str,
        merchant_id: &str,
        payee_id: &str,
        amount_paise: u64,
        currency: &Currency,
        evaluation_unix_ts: i64,
    ) -> Result<(), ReasonCode> {
        let record = self
            .approvals
            .get(token_id)
            .ok_or(ReasonCode::ApprovalNotFound)?;

        let params = ApprovalBindingParams {
            approval_token_id: record.approval_token_id.clone(),
            mission_id: record.mission_id.clone(),
            tx_id: record.tx_id.clone(),
            checkout_hash: record.checkout_hash.clone(),
            merchant_id: record.merchant_id.clone(),
            payee_id: record.payee_id.clone(),
            amount_paise: record.amount_paise,
            currency: record.currency.clone(),
            issued_at_unix_ts: record.issued_at_unix_ts,
            expires_at_unix_ts: record.expires_at_unix_ts,
        };
        let expected_tag =
            compute_hmac_hex(&self.signing_key, &canonical_approval_payload(&params));
        if !bool::from(
            expected_tag
                .as_bytes()
                .ct_eq(record.hmac_tag_hex.as_bytes()),
        ) {
            return Err(ReasonCode::ApprovalBindingMismatch);
        }

        if record.consumed {
            return Err(ReasonCode::ApprovalReplayDetected);
        }

        if evaluation_unix_ts > record.expires_at_unix_ts
            || evaluation_unix_ts < record.issued_at_unix_ts
        {
            return Err(ReasonCode::ApprovalExpired);
        }

        let binding_matches = record.mission_id == mission_id
            && record.tx_id == tx_id
            && record.checkout_hash == checkout_hash
            && record.merchant_id == merchant_id
            && record.payee_id == payee_id
            && record.amount_paise == amount_paise
            && &record.currency == currency;

        if !binding_matches {
            return Err(ReasonCode::ApprovalBindingMismatch);
        }

        Ok(())
    }

    /// Consume a previously validated approval token so it can never be replayed.
    pub fn consume(&mut self, token_id: &str) -> Result<(), ReasonCode> {
        let record = self
            .approvals
            .get_mut(token_id)
            .ok_or(ReasonCode::ApprovalNotFound)?;
        if record.consumed {
            return Err(ReasonCode::ApprovalReplayDetected);
        }
        record.consumed = true;
        Ok(())
    }
}

fn canonical_approval_payload(p: &ApprovalBindingParams) -> String {
    format!(
        "approval|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        p.approval_token_id,
        p.mission_id,
        p.tx_id,
        p.checkout_hash,
        p.merchant_id,
        p.payee_id,
        p.amount_paise,
        p.currency.as_str(),
        p.issued_at_unix_ts,
        p.expires_at_unix_ts,
    )
}

/// Compute lowercase hex HMAC-SHA256 tag.
pub fn compute_hmac_hex(key: &[u8; 32], message: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a hex HMAC-SHA256 tag.
pub fn verify_hmac_hex(key: &[u8; 32], message: &str, expected_hex: &str) -> bool {
    let actual = compute_hmac_hex(key, message);
    bool::from(actual.as_bytes().ct_eq(expected_hex.as_bytes()))
}
