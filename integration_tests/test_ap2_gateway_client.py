"""Unit tests for the PAYGUARD <-> AP2 gateway client and processor bridge."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto.jwk import JWK
from payguard_ap2.gateway_client import (
    AGENT_SIG_SCHEMA_VERSION,
    PayguardGatewayClient,
    PayguardGatewayConfig,
    canonical_json_bytes,
)
from payguard_ap2.processor_bridge import (
    _strip_private_jwk_fields,
    load_public_jwk_from_path,
    sanitize_credential_reference,
)


def test_ed25519_request_signing_matches_payguard_canonical_v1() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    cfg = PayguardGatewayConfig(
        gateway_url="http://127.0.0.1:8080",
        agent_id="AGT_AP2_TEST",
        key_id="agt-ap2-key-1",
        private_key=priv,
    )
    client = PayguardGatewayClient(cfg)
    body = b'{"z":1,"a":2}'
    headers = client.sign_request_headers(
        method="post",
        path="/v1/payments/ap2/execute",
        body=body,
        timestamp_unix=1777633200,
        nonce="nonce-test-12345678",
    )
    expected_payload = {
        "schema_version": AGENT_SIG_SCHEMA_VERSION,
        "agent_id": "AGT_AP2_TEST",
        "key_id": "agt-ap2-key-1",
        "timestamp_unix": 1777633200,
        "nonce": "nonce-test-12345678",
        "method": "POST",
        "path": "/v1/payments/ap2/execute",
        "content_type": "application/json",
        "body_sha256_hex": hashlib.sha256(body).hexdigest(),
    }
    canon = canonical_json_bytes(expected_payload)
    # Keys must be sorted and compact with no spaces.
    assert b": " not in canon
    assert canon == json.dumps(expected_payload, sort_keys=True, separators=(",", ":")).encode()

    sig_b64 = headers["X-Payguard-Signature"]
    sig = base64.urlsafe_b64decode(sig_b64 + "=" * ((4 - len(sig_b64) % 4) % 4))
    pub.verify(sig, canon)


def test_canonical_json_rejects_floats() -> None:
    with pytest.raises(ValueError, match="Floating-point"):
        canonical_json_bytes({"amount": 19.99})


def test_sanitize_credential_reference_never_exposes_raw_secrets() -> None:
    raw = {
        "type": "CARD",
        "token": "1111000000000000",
        "cryptogram": "fake_cryptogram_abc123",
        "card_holder_name": "Bugs Bunny",
    }
    ref = sanitize_credential_reference(raw)
    assert ref.startswith("ap2_card_ref_")
    assert "1111000000000000" not in ref
    assert "fake_cryptogram_abc123" not in ref
    assert "Bugs Bunny" not in ref


def test_load_public_jwk_strips_private_scalar(tmp_path) -> None:
    raw_key = ec.generate_private_key(ec.SECP256R1())
    jwk_full = json.loads(JWK.from_pyca(raw_key).export())
    assert "d" in jwk_full
    jwk_path = tmp_path / "key.jwk"
    jwk_path.write_text(json.dumps(jwk_full), encoding="utf-8")

    pub = load_public_jwk_from_path(jwk_path)
    assert "d" not in pub
    assert pub["kty"] == "EC"
    assert pub["crv"] == "P-256"

    with pytest.raises(ValueError, match="EC P-256"):
        _strip_private_jwk_fields({"kty": "RSA", "n": "x", "e": "AQAB"})
