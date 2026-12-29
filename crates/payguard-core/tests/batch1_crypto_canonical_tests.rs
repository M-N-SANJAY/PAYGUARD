//! Batch 1 tests: canonical serialization, AES-256-GCM, versioned key management, and Ed25519 verification.

use std::collections::HashSet;

use ed25519_dalek::{Signer, SigningKey};
use payguard_core::{
    canonical_bytes, canonical_sha256_hex, decrypt_aes256_gcm, encrypt_aes256_gcm,
    generate_csprng_bytes, reencrypt_to_active, verify_ed25519_http_request, AADContext,
    CanonicalAgentHttpSigPayloadV1, CanonicalApprovalPayloadV1, CanonicalError,
    CanonicalPermitPayloadV1, CryptoError, KeyPurpose, KeyRing, RuntimeMode, VersionedSecretKey,
    CANONICAL_APPROVAL_V1, CANONICAL_PERMIT_V1,
};

#[test]
fn canonical_json_is_deterministic_nfc_and_forbids_floats() {
    // Field order invariance.
    let a = serde_json::json!({"z": 1, "a": null, "m": "hello <world> & friends"});
    let b = serde_json::json!({"m": "hello <world> & friends", "z": 1, "a": null});
    let ba = canonical_bytes(&a).unwrap();
    let bb = canonical_bytes(&b).unwrap();
    assert_eq!(ba, bb);
    assert_eq!(
        String::from_utf8(ba).unwrap(),
        r#"{"a":null,"m":"hello <world> & friends","z":1}"#
    );

    // Unicode NFC normalization ("Cafe\u{0301}" == "Caf\u{00e9}") and CRLF -> LF.
    let nfd = serde_json::json!({"name": "Cafe\u{0301}\r\nline2"});
    let nfc = serde_json::json!({"name": "Caf\u{00e9}\nline2"});
    assert_eq!(
        canonical_bytes(&nfd).unwrap(),
        canonical_bytes(&nfc).unwrap()
    );
    assert_eq!(
        canonical_sha256_hex(&nfd).unwrap(),
        canonical_sha256_hex(&nfc).unwrap()
    );

    // Floating-point numbers MUST be rejected.
    assert_eq!(
        canonical_bytes(&serde_json::json!({"amount": 100.5})),
        Err(CanonicalError::FloatingPointForbidden)
    );
    assert_eq!(
        canonical_bytes(&serde_json::json!({"amount": 100.0})),
        Err(CanonicalError::FloatingPointForbidden)
    );
}

#[test]
fn canonical_permit_and_approval_prevent_pipe_delimiter_collisions() {
    let p1 = CanonicalPermitPayloadV1 {
        schema_version: CANONICAL_PERMIT_V1,
        permit_id: "PMT_1",
        signing_key_id: "permit-k1",
        tx_id: "a|b",
        mission_id: "c",
        agent_id: "AGENT_001",
        merchant_id: "M1",
        payee_id: "P1",
        authorized_amount_paise: 100_000,
        currency: "INR",
        checkout_hash: "h",
        issued_at_unix_ts: 1000,
        expires_at_unix_ts: 1300,
    };
    let p2 = CanonicalPermitPayloadV1 {
        tx_id: "a",
        mission_id: "b|c",
        ..p1.clone()
    };
    assert_ne!(canonical_bytes(&p1).unwrap(), canonical_bytes(&p2).unwrap());

    let a1 = CanonicalApprovalPayloadV1 {
        schema_version: CANONICAL_APPROVAL_V1,
        approval_token_id: "APR_1",
        signing_key_id: "apr-k1",
        mission_id: "m|x",
        tx_id: "y",
        checkout_hash: "h",
        merchant_id: "M1",
        payee_id: "P1",
        amount_paise: 50_000,
        currency: "INR",
        issued_at_unix_ts: 1000,
        expires_at_unix_ts: 1300,
    };
    let a2 = CanonicalApprovalPayloadV1 {
        mission_id: "m",
        tx_id: "x|y",
        ..a1.clone()
    };
    assert_ne!(canonical_bytes(&a1).unwrap(), canonical_bytes(&a2).unwrap());
}

#[test]
fn keyring_rejects_fixture_weak_and_malformed_keys_and_redacts_debug() {
    assert_eq!(
        RuntimeMode::parse("production").unwrap(),
        RuntimeMode::Production
    );
    assert_eq!(RuntimeMode::parse("dev").unwrap(), RuntimeMode::Development);
    assert!(RuntimeMode::parse("staging-unknown").is_err());

    for fill in [0x00u8, 0x11u8, 0x22u8, 0x33u8, 0xffu8] {
        let spec = format!("bad-k1:v1:{}", hex::encode([fill; 32]));
        let err = KeyRing::parse_env_spec(KeyPurpose::PermitSigningHmac, &spec, false);
        assert!(
            matches!(err, Err(CryptoError::ForbiddenWeakOrFixtureKey { .. })),
            "fill=0x{fill:02x} must be rejected: {err:?}"
        );
    }

    // Wrong length & bad syntax rejected.
    assert!(KeyRing::parse_env_spec(KeyPurpose::PermitSigningHmac, "k1:v1:abcd", false).is_err());
    assert!(KeyRing::parse_env_spec(KeyPurpose::PermitSigningHmac, "k1:1:abcd", false).is_err());

    // Valid CSPRNG key parses and never leaks bytes in Debug output.
    let raw = generate_csprng_bytes::<32>().unwrap();
    let hex_secret = hex::encode(raw);
    let spec = format!("permit-k1:v1:{hex_secret}");
    let ring = KeyRing::parse_env_spec(KeyPurpose::PermitSigningHmac, &spec, false).unwrap();
    let dbg = format!("{ring:?}");
    assert!(!dbg.contains(&hex_secret));
    assert!(dbg.contains("[REDACTED]"));

    // Signing and verification honor key rotation.
    let (kid1, ver1, sig1) = ring.sign_hmac_hex(b"hello");
    assert_eq!(kid1, "permit-k1");
    assert_eq!(ver1, 1);
    assert!(ring.verify_hmac_hex(&kid1, b"hello", &sig1));
    assert!(!ring.verify_hmac_hex("unknown-key", b"hello", &sig1));
    assert!(!ring.verify_hmac_hex("", b"hello", &sig1));

    let mut rotated = ring.clone();
    let raw2 = generate_csprng_bytes::<32>().unwrap();
    rotated
        .rotate(VersionedSecretKey::new("permit-k2", 2, raw2).unwrap())
        .unwrap();
    assert_eq!(rotated.active().key_id, "permit-k2");
    assert!(rotated.verify_hmac_hex(&kid1, b"hello", &sig1));
}

#[test]
fn aes256_gcm_roundtrip_nonce_uniqueness_tamper_rejection_and_rotation() {
    let mut ring =
        KeyRing::generate_ephemeral(KeyPurpose::DataEncryptionAes256Gcm, "enc-test", 1).unwrap();
    let aad = AADContext::new("webauthn_challenge", "chal-001", 1);
    let plaintext = b"confidential webauthn session payload";

    // Unique 96-bit nonces across 1,000 encryptions.
    let mut nonces = HashSet::new();
    for _ in 0..1000 {
        let env = encrypt_aes256_gcm(&ring, plaintext, &aad).unwrap();
        assert!(nonces.insert(env.nonce), "duplicate nonce generated!");
    }

    let env = encrypt_aes256_gcm(&ring, plaintext, &aad).unwrap();
    assert_eq!(decrypt_aes256_gcm(&ring, &env, &aad).unwrap(), plaintext);

    // Modified ciphertext rejected.
    let mut bad_ct = env.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        decrypt_aes256_gcm(&ring, &bad_ct, &aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Modified authentication tag rejected.
    let mut bad_tag = env.clone();
    let last = bad_tag.ciphertext.len() - 1;
    bad_tag.ciphertext[last] ^= 0x80;
    assert_eq!(
        decrypt_aes256_gcm(&ring, &bad_tag, &aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Modified nonce rejected.
    let mut bad_nonce = env.clone();
    bad_nonce.nonce[0] ^= 0x01;
    assert_eq!(
        decrypt_aes256_gcm(&ring, &bad_nonce, &aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Modified AAD (id, type, version) rejected.
    assert!(decrypt_aes256_gcm(
        &ring,
        &env,
        &AADContext::new("webauthn_challenge", "chal-002", 1)
    )
    .is_err());
    assert!(
        decrypt_aes256_gcm(&ring, &env, &AADContext::new("other_type", "chal-001", 1)).is_err()
    );
    assert!(decrypt_aes256_gcm(
        &ring,
        &env,
        &AADContext::new("webauthn_challenge", "chal-001", 2)
    )
    .is_err());
    assert!(encrypt_aes256_gcm(&ring, plaintext, &AADContext::new("", "chal-001", 1)).is_err());

    // Wrong key rejected.
    let other_ring =
        KeyRing::generate_ephemeral(KeyPurpose::DataEncryptionAes256Gcm, "enc-test", 1).unwrap();
    assert_eq!(
        decrypt_aes256_gcm(&other_ring, &env, &aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Key rotation & re-encryption under v2 with fresh nonce.
    let k2 = generate_csprng_bytes::<32>().unwrap();
    ring.rotate(VersionedSecretKey::new("enc-test-v2", 2, k2).unwrap())
        .unwrap();
    assert_eq!(decrypt_aes256_gcm(&ring, &env, &aad).unwrap(), plaintext);
    let env_v2 = reencrypt_to_active(&ring, &env, &aad).unwrap();
    assert_eq!(env_v2.key_id, "enc-test-v2");
    assert_eq!(env_v2.key_version, 2);
    assert_ne!(env_v2.nonce, env.nonce);
    assert_eq!(decrypt_aes256_gcm(&ring, &env_v2, &aad).unwrap(), plaintext);
}

#[test]
fn ed25519_http_signature_verification_and_tampering_checks() {
    let seed = generate_csprng_bytes::<32>().unwrap();
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();

    let payload = CanonicalAgentHttpSigPayloadV1::new(
        "AGENT_001",
        "key-ed25519-v1",
        1_798_564_534,
        "nonce-abc-123",
        "POST",
        "/v1/payments/authorize",
        "application/json",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    let msg = canonical_bytes(&payload).unwrap();
    let sig_bytes = signing_key.sign(&msg).to_bytes();

    assert!(verify_ed25519_http_request(&pub_bytes, &payload, &sig_bytes).is_ok());

    let altered_path = CanonicalAgentHttpSigPayloadV1::new(
        payload.agent_id,
        payload.key_id,
        payload.timestamp_unix,
        payload.nonce,
        payload.method,
        "/v1/payments/TX_1/dispatch",
        payload.content_type,
        payload.body_sha256_hex,
    );
    assert_eq!(
        verify_ed25519_http_request(&pub_bytes, &altered_path, &sig_bytes),
        Err(CryptoError::InvalidSignature)
    );

    let altered_body = CanonicalAgentHttpSigPayloadV1::new(
        payload.agent_id,
        payload.key_id,
        payload.timestamp_unix,
        payload.nonce,
        payload.method,
        payload.path,
        payload.content_type,
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(
        verify_ed25519_http_request(&pub_bytes, &altered_body, &sig_bytes),
        Err(CryptoError::InvalidSignature)
    );
}
