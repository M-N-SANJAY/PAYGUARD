//! Agent credential authentication, principal separation, and bound user approvals.
//!
//! All secret token comparisons use constant-time HMAC tag comparison (`subtle::ConstantTimeEq`).
//! Only a verified `HumanUserCredential` can issue approvals or modify Mission permissions.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::canonical::{canonical_bytes, CanonicalApprovalPayloadV1, CANONICAL_APPROVAL_V1};
use crate::crypto::{KeyPurpose, KeyRing, VersionedSecretKey};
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
    token_hmac_key_id: String,
    token_hmac_hex: String,
    pub ap2_public_jwk: Option<serde_json::Value>,
}

/// Registry holding registered agents and constant-time credential verification.
#[derive(Debug, Clone)]
pub struct AgentRegistry {
    auth_keyring: KeyRing,
    agents: BTreeMap<String, AgentRecord>,
}

impl AgentRegistry {
    /// Deterministic test/fixture constructor wrapping a single 32-byte key.
    pub fn new(auth_key: [u8; 32]) -> Self {
        let key = VersionedSecretKey::new("test-agent-auth-v1", 1, auth_key)
            .expect("static test key_id and version are valid");
        Self {
            auth_keyring: KeyRing::from_single_key(KeyPurpose::AgentAuthHmac, key),
            agents: BTreeMap::new(),
        }
    }

    /// Runtime constructor using a versioned CSPRNG/env-loaded `KeyRing`.
    pub fn new_with_keyring(auth_keyring: KeyRing) -> Self {
        Self {
            auth_keyring,
            agents: BTreeMap::new(),
        }
    }

    pub fn active_key_id(&self) -> &str {
        &self.auth_keyring.active().key_id
    }

    pub fn register_agent(
        &mut self,
        agent_id: impl Into<String>,
        secret_token: &str,
        ap2_public_jwk: Option<serde_json::Value>,
    ) {
        let id = agent_id.into();
        let msg = format!("agent:{id}:{secret_token}");
        let (key_id, _ver, tag) = self.auth_keyring.sign_hmac_hex(msg.as_bytes());
        self.agents.insert(
            id.clone(),
            AgentRecord {
                agent_id: id,
                token_hmac_key_id: key_id,
                token_hmac_hex: tag,
                ap2_public_jwk,
            },
        );
    }

    pub fn authenticate(&self, cred: &AgentCredential) -> Option<&AgentRecord> {
        let record = self.agents.get(&cred.presenting_id)?;
        let msg = format!("agent:{}:{}", cred.presenting_id, cred.secret_token);
        if self.auth_keyring.verify_hmac_hex(
            &record.token_hmac_key_id,
            msg.as_bytes(),
            &record.token_hmac_hex,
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
    #[serde(default)]
    pub signing_key_id: String,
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
    approval_keyring: KeyRing,
    human_user_id: Option<String>,
    human_token_key_id: Option<String>,
    human_token_hmac_hex: Option<String>,
    approvals: BTreeMap<String, UserApprovalRecord>,
}

impl ApprovalRegistry {
    /// Deterministic test/fixture constructor with one configured human test user.
    pub fn new(
        signing_key: [u8; 32],
        human_user_id: impl Into<String>,
        human_secret_token: &str,
    ) -> Self {
        let key = VersionedSecretKey::new("test-approval-v1", 1, signing_key)
            .expect("static test key_id and version are valid");
        let approval_keyring = KeyRing::from_single_key(KeyPurpose::ApprovalSigningHmac, key);
        let uid = human_user_id.into();
        let msg = format!("human:{uid}:{human_secret_token}");
        let (key_id, _ver, tag) = approval_keyring.sign_hmac_hex(msg.as_bytes());
        Self {
            approval_keyring,
            human_user_id: Some(uid),
            human_token_key_id: Some(key_id),
            human_token_hmac_hex: Some(tag),
            approvals: BTreeMap::new(),
        }
    }

    /// Runtime constructor using a versioned CSPRNG/env-loaded `KeyRing` and NO hardcoded human secret.
    pub fn new_runtime(approval_keyring: KeyRing) -> Self {
        Self {
            approval_keyring,
            human_user_id: None,
            human_token_key_id: None,
            human_token_hmac_hex: None,
            approvals: BTreeMap::new(),
        }
    }

    pub fn active_key_id(&self) -> &str {
        &self.approval_keyring.active().key_id
    }

    /// Constant-time HMAC verification against the approval keyring (used by stateless authoritative evaluation).
    pub fn verify_hmac_hex(&self, key_id: &str, message: &[u8], expected_hex: &str) -> bool {
        self.approval_keyring
            .verify_hmac_hex(key_id, message, expected_hex)
    }

    /// Authenticate that the caller is the authorized human user (never an AI agent).
    pub fn verify_human_approver(&self, cred: &HumanUserCredential) -> Result<(), ReasonCode> {
        if cred.role != PrincipalRole::HumanUser {
            return Err(ReasonCode::UnauthorizedApprover);
        }
        let (Some(expected_uid), Some(key_id), Some(expected_tag)) = (
            self.human_user_id.as_deref(),
            self.human_token_key_id.as_deref(),
            self.human_token_hmac_hex.as_deref(),
        ) else {
            return Err(ReasonCode::UnauthorizedApprover);
        };
        if cred.user_id != expected_uid {
            return Err(ReasonCode::UnauthorizedApprover);
        }
        let msg = format!("human:{}:{}", cred.user_id, cred.secret_token);
        if self
            .approval_keyring
            .verify_hmac_hex(key_id, msg.as_bytes(), expected_tag)
        {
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

        let active_key_id = self.approval_keyring.active().key_id.clone();
        let canonical = canonical_approval_bytes(&params, &active_key_id)?;
        let (signing_key_id, _ver, hmac_tag_hex) = self.approval_keyring.sign_hmac_hex(&canonical);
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
                signing_key_id,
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
        let canonical = canonical_approval_bytes(&params, &record.signing_key_id)?;
        if !self.approval_keyring.verify_hmac_hex(
            &record.signing_key_id,
            &canonical,
            &record.hmac_tag_hex,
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

/// Produce unambiguous, versioned canonical JSON bytes for a human approval binding.
pub fn canonical_approval_bytes(
    p: &ApprovalBindingParams,
    signing_key_id: &str,
) -> Result<Vec<u8>, ReasonCode> {
    let payload = CanonicalApprovalPayloadV1 {
        schema_version: CANONICAL_APPROVAL_V1,
        approval_token_id: &p.approval_token_id,
        signing_key_id,
        mission_id: &p.mission_id,
        tx_id: &p.tx_id,
        checkout_hash: &p.checkout_hash,
        merchant_id: &p.merchant_id,
        payee_id: &p.payee_id,
        amount_paise: p.amount_paise,
        currency: p.currency.as_str(),
        issued_at_unix_ts: p.issued_at_unix_ts,
        expires_at_unix_ts: p.expires_at_unix_ts,
    };
    canonical_bytes(&payload).map_err(|_| ReasonCode::ApprovalBindingMismatch)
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
