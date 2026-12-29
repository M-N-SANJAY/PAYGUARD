//! OS-CSPRNG key management, AES-256-GCM authenticated encryption, and Ed25519 verification.
//!
//! Security rules:
//! - Production mode fails closed if ANY required runtime key is missing, invalid, or matches a fixture/uniform pattern.
//! - Development mode generates fresh OS-CSPRNG ephemeral keys for unset env vars, and STILL rejects weak/fixture keys
//!   when env vars are explicitly supplied.
//! - Secret key material is wrapped in `Zeroizing<[u8; 32]>` and redacted from `Debug` output.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonical::{canonical_bytes, CanonicalAgentHttpSigPayloadV1, CanonicalError};

type HmacSha256 = Hmac<Sha256>;

pub const AES_GCM_ENVELOPE_VERSION_V1: &str = "payguard.aes256gcm.v1";
pub const AAD_FORMAT_VERSION_V1: &str = "payguard.aad.v1";
const AES_GCM_NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;

const FORBIDDEN_FIXTURE_LITERAL: &[u8; 32] = b"payguard-test-fixture-key-000000";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("OS CSPRNG failure: {0}")]
    RandomnessFailed(String),
    #[error("invalid PAYGUARD_ENV value '{0}': expected 'production' or 'development'")]
    InvalidRuntimeMode(String),
    #[error("missing required production key environment variable '{0}'")]
    MissingRequiredKey(&'static str),
    #[error("invalid key specification for {purpose}: {detail}")]
    InvalidKeySpec {
        purpose: &'static str,
        detail: String,
    },
    #[error("forbidden weak or fixture key rejected for {purpose} (key_id='{key_id}')")]
    ForbiddenWeakOrFixtureKey {
        purpose: &'static str,
        key_id: String,
    },
    #[error("key not found in keyring: key_id='{key_id}' version={key_version}")]
    KeyNotFound { key_id: String, key_version: u32 },
    #[error("invalid AAD context: {0}")]
    InvalidAad(String),
    #[error("unsupported encryption envelope version '{0}'")]
    UnsupportedEnvelopeVersion(String),
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("authenticated decryption failed")]
    AuthenticationFailed,
    #[error("invalid Ed25519 public key or signature")]
    InvalidSignature,
    #[error("canonical encoding error: {0}")]
    Canonical(#[from] CanonicalError),
}

/// Generate cryptographically secure random bytes from the host OS CSPRNG.
pub fn generate_csprng_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| CryptoError::RandomnessFailed(e.to_string()))?;
    Ok(buf)
}

/// Runtime execution mode controlling key-management strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    Production,
    Development,
    Test,
}

impl RuntimeMode {
    /// Parse `PAYGUARD_ENV`. Empty/"development"/"dev" -> Development; "production"/"prod" -> Production.
    /// Any unrecognized value fails closed.
    pub fn from_env() -> Result<Self, CryptoError> {
        match std::env::var("PAYGUARD_ENV") {
            Err(_) => Ok(RuntimeMode::Development),
            Ok(raw) => Self::parse(&raw),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "development" | "dev" => Ok(RuntimeMode::Development),
            "production" | "prod" => Ok(RuntimeMode::Production),
            _ => Err(CryptoError::InvalidRuntimeMode(raw.trim().to_string())),
        }
    }
}

/// Distinct cryptographic key purposes enforcing strict key separation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    AgentAuthHmac,
    ApprovalSigningHmac,
    PermitSigningHmac,
    DataEncryptionAes256Gcm,
}

impl KeyPurpose {
    pub const fn env_var_name(self) -> &'static str {
        match self {
            KeyPurpose::AgentAuthHmac => "PAYGUARD_AGENT_AUTH_KEY",
            KeyPurpose::ApprovalSigningHmac => "PAYGUARD_APPROVAL_SIGNING_KEY",
            KeyPurpose::PermitSigningHmac => "PAYGUARD_PERMIT_SIGNING_KEY",
            KeyPurpose::DataEncryptionAes256Gcm => "PAYGUARD_DATA_ENCRYPTION_KEY",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            KeyPurpose::AgentAuthHmac => "AGENT_AUTH_HMAC",
            KeyPurpose::ApprovalSigningHmac => "APPROVAL_SIGNING_HMAC",
            KeyPurpose::PermitSigningHmac => "PERMIT_SIGNING_HMAC",
            KeyPurpose::DataEncryptionAes256Gcm => "DATA_ENCRYPTION_AES256GCM",
        }
    }

    pub const fn short_name(self) -> &'static str {
        match self {
            KeyPurpose::AgentAuthHmac => "agent-auth",
            KeyPurpose::ApprovalSigningHmac => "approval",
            KeyPurpose::PermitSigningHmac => "permit",
            KeyPurpose::DataEncryptionAes256Gcm => "data-enc",
        }
    }
}

/// Detect uniform placeholder/fixture keys such as `[0x00; 32]`, `[0x11; 32]`, `[0x22; 32]`, `[0x33; 32]`.
pub fn is_forbidden_weak_or_fixture_key(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|&b| b == bytes[0]) || bytes == FORBIDDEN_FIXTURE_LITERAL
}

/// A single 256-bit versioned symmetric secret key whose material is zeroized on drop.
#[derive(Clone)]
pub struct VersionedSecretKey {
    pub key_id: String,
    pub key_version: u32,
    secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for VersionedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionedSecretKey")
            .field("key_id", &self.key_id)
            .field("key_version", &self.key_version)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl VersionedSecretKey {
    pub fn new(
        key_id: impl Into<String>,
        key_version: u32,
        secret: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let id = key_id.into();
        if !is_valid_key_id(&id) {
            return Err(CryptoError::InvalidKeySpec {
                purpose: "KEY",
                detail: "key_id must match ^[A-Za-z0-9._-]{3,64}$".to_string(),
            });
        }
        if key_version == 0 {
            return Err(CryptoError::InvalidKeySpec {
                purpose: "KEY",
                detail: "key_version must be >= 1".to_string(),
            });
        }
        Ok(Self {
            key_id: id,
            key_version,
            secret: Zeroizing::new(secret),
        })
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }
}

fn is_valid_key_id(id: &str) -> bool {
    let len = id.len();
    (3..=64).contains(&len)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn decode_32_byte_secret(encoded: &str) -> Result<[u8; 32], String> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err("secret material is empty".to_string());
    }
    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|_| "invalid hex encoding".to_string())?
    } else if let Ok(b) = B64_STD.decode(trimmed) {
        b
    } else if let Ok(b) = URL_SAFE_NO_PAD.decode(trimmed) {
        b
    } else if let Ok(b) = URL_SAFE.decode(trimmed) {
        b
    } else {
        return Err("secret must be 64-char hex or base64 encoding of 32 bytes".to_string());
    };
    if decoded.len() != 32 {
        return Err(format!(
            "decoded secret must be exactly 32 bytes (got {})",
            decoded.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Versioned keyring supporting rotation while keeping retired keys available for verification/decryption.
#[derive(Clone, Debug)]
pub struct KeyRing {
    purpose: KeyPurpose,
    active_index: usize,
    keys: Vec<VersionedSecretKey>,
}

impl KeyRing {
    /// Parse comma-separated `<key_id>:v<version>:<hex64_or_base64_32bytes>` entries.
    /// Highest `key_version` becomes the active signing/encryption key.
    pub fn parse_env_spec(
        purpose: KeyPurpose,
        spec: &str,
        allow_fixture: bool,
    ) -> Result<Self, CryptoError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(CryptoError::InvalidKeySpec {
                purpose: purpose.as_str(),
                detail: "key spec must not be empty".to_string(),
            });
        }

        let mut keys: Vec<VersionedSecretKey> = Vec::new();
        for entry in trimmed.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: "empty entry in comma-separated key list".to_string(),
                });
            }
            let mut parts = entry.splitn(3, ':');
            let (Some(key_id), Some(ver_raw), Some(secret_raw)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err(CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: "expected format <key_id>:v<version>:<hex64_or_base64_32bytes>"
                        .to_string(),
                });
            };
            let key_id = key_id.trim();
            if !is_valid_key_id(key_id) {
                return Err(CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: format!("invalid key_id '{key_id}'"),
                });
            }
            let ver_digits = ver_raw
                .trim()
                .strip_prefix('v')
                .or_else(|| ver_raw.trim().strip_prefix('V'))
                .ok_or_else(|| CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: "version segment must start with 'v'".to_string(),
                })?;
            let key_version: u32 = ver_digits
                .parse()
                .map_err(|_| CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: "version must be a positive integer".to_string(),
                })?;
            if key_version == 0 {
                return Err(CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: "version must be >= 1".to_string(),
                });
            }
            if keys
                .iter()
                .any(|k| k.key_id == key_id || k.key_version == key_version)
            {
                return Err(CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail: format!("duplicate key_id '{key_id}' or version v{key_version}"),
                });
            }

            let secret = decode_32_byte_secret(secret_raw).map_err(|detail| {
                CryptoError::InvalidKeySpec {
                    purpose: purpose.as_str(),
                    detail,
                }
            })?;
            if !allow_fixture && is_forbidden_weak_or_fixture_key(&secret) {
                return Err(CryptoError::ForbiddenWeakOrFixtureKey {
                    purpose: purpose.as_str(),
                    key_id: key_id.to_string(),
                });
            }
            keys.push(VersionedSecretKey::new(key_id, key_version, secret)?);
        }

        let active_index = keys
            .iter()
            .enumerate()
            .max_by_key(|(_, k)| k.key_version)
            .map(|(idx, _)| idx)
            .expect("keys non-empty");

        Ok(Self {
            purpose,
            active_index,
            keys,
        })
    }

    /// Construct a single-key ring directly (intended for deterministic unit tests).
    pub fn from_single_key(purpose: KeyPurpose, key: VersionedSecretKey) -> Self {
        Self {
            purpose,
            active_index: 0,
            keys: vec![key],
        }
    }

    /// Generate a fresh OS-CSPRNG ephemeral key ring (used in Development mode when env var unset).
    pub fn generate_ephemeral(
        purpose: KeyPurpose,
        key_id_prefix: &str,
        version: u32,
    ) -> Result<Self, CryptoError> {
        let secret = generate_csprng_bytes::<32>()?;
        let key_id = format!("{key_id_prefix}-v{version}");
        Ok(Self::from_single_key(
            purpose,
            VersionedSecretKey::new(key_id, version, secret)?,
        ))
    }

    pub fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    pub fn active(&self) -> &VersionedSecretKey {
        &self.keys[self.active_index]
    }

    pub fn find_by_id(&self, key_id: &str) -> Option<&VersionedSecretKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }

    pub fn find_by_id_and_version(
        &self,
        key_id: &str,
        key_version: u32,
    ) -> Option<&VersionedSecretKey> {
        self.keys
            .iter()
            .find(|k| k.key_id == key_id && k.key_version == key_version)
    }

    /// Rotate to a new key, retaining previous keys so existing permits/ciphertexts remain verifiable.
    pub fn rotate(&mut self, new_key: VersionedSecretKey) -> Result<(), CryptoError> {
        if is_forbidden_weak_or_fixture_key(new_key.secret_bytes()) {
            return Err(CryptoError::ForbiddenWeakOrFixtureKey {
                purpose: self.purpose.as_str(),
                key_id: new_key.key_id,
            });
        }
        if self
            .keys
            .iter()
            .any(|k| k.key_id == new_key.key_id || k.key_version == new_key.key_version)
        {
            return Err(CryptoError::InvalidKeySpec {
                purpose: self.purpose.as_str(),
                detail: format!(
                    "duplicate key_id '{}' or version v{}",
                    new_key.key_id, new_key.key_version
                ),
            });
        }
        self.keys.push(new_key);
        self.active_index = self.keys.len() - 1;
        Ok(())
    }

    /// Compute lowercase hex HMAC-SHA256 using the active key, returning `(key_id, key_version, hmac_hex)`.
    pub fn sign_hmac_hex(&self, message: &[u8]) -> (String, u32, String) {
        let active = self.active();
        let tag = compute_hmac_bytes_hex(active.secret_bytes(), message);
        (active.key_id.clone(), active.key_version, tag)
    }

    /// Constant-time HMAC-SHA256 verification against the specified `key_id`.
    /// Unknown or empty `key_id` fails closed.
    pub fn verify_hmac_hex(&self, key_id: &str, message: &[u8], expected_hex: &str) -> bool {
        if key_id.is_empty() {
            return false;
        }
        let Some(key) = self.find_by_id(key_id) else {
            return false;
        };
        let actual = compute_hmac_bytes_hex(key.secret_bytes(), message);
        bool::from(actual.as_bytes().ct_eq(expected_hex.as_bytes()))
    }
}

fn compute_hmac_bytes_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

/// Validated runtime cryptographic key configuration loaded from the environment.
#[derive(Clone, Debug)]
pub struct RuntimeKeyConfig {
    pub mode: RuntimeMode,
    pub agent_auth_keys: KeyRing,
    pub approval_signing_keys: KeyRing,
    pub permit_signing_keys: KeyRing,
    pub data_encryption_keys: KeyRing,
}

impl RuntimeKeyConfig {
    /// Load keys from process environment variables.
    /// Fails closed in `Production` if any key is missing/invalid/weak.
    /// In `Development`, generates OS-CSPRNG ephemeral keys for unset vars, while strictly rejecting
    /// weak/fixture/malformed keys if explicitly provided.
    pub fn from_env() -> Result<Self, CryptoError> {
        let mode = RuntimeMode::from_env()?;
        let load = |purpose: KeyPurpose| -> Result<KeyRing, CryptoError> {
            match std::env::var(purpose.env_var_name()) {
                Ok(val) if !val.trim().is_empty() => KeyRing::parse_env_spec(purpose, &val, false),
                _ if mode == RuntimeMode::Production => {
                    Err(CryptoError::MissingRequiredKey(purpose.env_var_name()))
                }
                _ => KeyRing::generate_ephemeral(
                    purpose,
                    &format!("dev-ephemeral-{}", purpose.short_name()),
                    1,
                ),
            }
        };

        Ok(Self {
            mode,
            agent_auth_keys: load(KeyPurpose::AgentAuthHmac)?,
            approval_signing_keys: load(KeyPurpose::ApprovalSigningHmac)?,
            permit_signing_keys: load(KeyPurpose::PermitSigningHmac)?,
            data_encryption_keys: load(KeyPurpose::DataEncryptionAes256Gcm)?,
        })
    }

    /// Construct a deterministic test-only key configuration (never use in runtime/worker paths).
    pub fn from_test_keys(
        agent_auth_key: [u8; 32],
        approval_key: [u8; 32],
        permit_key: [u8; 32],
        data_enc_key: [u8; 32],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            mode: RuntimeMode::Test,
            agent_auth_keys: KeyRing::from_single_key(
                KeyPurpose::AgentAuthHmac,
                VersionedSecretKey::new("test-agent-auth-v1", 1, agent_auth_key)?,
            ),
            approval_signing_keys: KeyRing::from_single_key(
                KeyPurpose::ApprovalSigningHmac,
                VersionedSecretKey::new("test-approval-v1", 1, approval_key)?,
            ),
            permit_signing_keys: KeyRing::from_single_key(
                KeyPurpose::PermitSigningHmac,
                VersionedSecretKey::new("test-permit-v1", 1, permit_key)?,
            ),
            data_encryption_keys: KeyRing::from_single_key(
                KeyPurpose::DataEncryptionAes256Gcm,
                VersionedSecretKey::new("test-data-enc-v1", 1, data_enc_key)?,
            ),
        })
    }
}

/// Associated Authenticated Data (AAD) context bound to record type, identity, and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AADContext {
    pub record_type: String,
    pub record_id: String,
    pub record_version: u64,
}

impl AADContext {
    pub fn new(
        record_type: impl Into<String>,
        record_id: impl Into<String>,
        record_version: u64,
    ) -> Self {
        Self {
            record_type: record_type.into(),
            record_id: record_id.into(),
            record_version,
        }
    }

    /// Encode unambiguously using length-prefixed UTF-8 segments matching Go's `AADContext.Bytes()`.
    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.record_type.trim().is_empty() {
            return Err(CryptoError::InvalidAad(
                "record_type must be non-empty".to_string(),
            ));
        }
        if self.record_id.trim().is_empty() {
            return Err(CryptoError::InvalidAad(
                "record_id must be non-empty".to_string(),
            ));
        }
        Ok(format!(
            "{AAD_FORMAT_VERSION_V1}|{}:{}|{}:{}|v{}",
            self.record_type.len(),
            self.record_type,
            self.record_id.len(),
            self.record_id,
            self.record_version
        )
        .into_bytes())
    }
}

/// Self-describing AES-256-GCM ciphertext envelope supporting versioned key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub schema_version: String,
    pub key_id: String,
    pub key_version: u32,
    pub nonce: [u8; AES_GCM_NONCE_LEN],
    /// Ciphertext concatenated with the 16-byte GCM authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Encrypt plaintext with the active key in `ring` using a fresh 96-bit OS-CSPRNG nonce and AAD.
pub fn encrypt_aes256_gcm(
    ring: &KeyRing,
    plaintext: &[u8],
    aad: &AADContext,
) -> Result<EncryptedEnvelope, CryptoError> {
    let aad_bytes = aad.to_aad_bytes()?;
    let active = ring.active();
    let nonce_bytes = generate_csprng_bytes::<AES_GCM_NONCE_LEN>()?;
    let key = Key::<Aes256Gcm>::from_slice(active.secret_bytes());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedEnvelope {
        schema_version: AES_GCM_ENVELOPE_VERSION_V1.to_string(),
        key_id: active.key_id.clone(),
        key_version: active.key_version,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypt and authenticate an `EncryptedEnvelope` using the exact `(key_id, key_version)` and AAD.
/// Rejects any modification to ciphertext, tag, nonce, key, version, or AAD.
pub fn decrypt_aes256_gcm(
    ring: &KeyRing,
    envelope: &EncryptedEnvelope,
    aad: &AADContext,
) -> Result<Vec<u8>, CryptoError> {
    if envelope.schema_version != AES_GCM_ENVELOPE_VERSION_V1 {
        return Err(CryptoError::UnsupportedEnvelopeVersion(
            envelope.schema_version.clone(),
        ));
    }
    if envelope.ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let aad_bytes = aad.to_aad_bytes()?;
    let key_entry = ring
        .find_by_id_and_version(&envelope.key_id, envelope.key_version)
        .ok_or_else(|| CryptoError::KeyNotFound {
            key_id: envelope.key_id.clone(),
            key_version: envelope.key_version,
        })?;
    let key = Key::<Aes256Gcm>::from_slice(key_entry.secret_bytes());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&envelope.nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Re-encrypt an authenticated envelope under the keyring's active key using a fresh 96-bit nonce.
pub fn reencrypt_to_active(
    ring: &KeyRing,
    envelope: &EncryptedEnvelope,
    aad: &AADContext,
) -> Result<EncryptedEnvelope, CryptoError> {
    let plaintext = Zeroizing::new(decrypt_aes256_gcm(ring, envelope, aad)?);
    encrypt_aes256_gcm(ring, &plaintext, aad)
}

/// Strictly verify an Ed25519 signature over the canonical `payguard.agent-sig.v1` HTTP payload.
pub fn verify_ed25519_http_request(
    public_key_bytes: &[u8; 32],
    payload: &CanonicalAgentHttpSigPayloadV1<'_>,
    signature_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key_bytes).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(signature_bytes);
    let msg = canonical_bytes(payload)?;
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}
