"""Unit tests for PAYGUARD's official AP2 verification adapter."""

from __future__ import annotations

import base64
import json

from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.mandate import MandateClient
from ap2.sdk.utils import b64url_encode
from payguard_ap2.fixtures import (
    BASE_EVAL_TS,
    BASE_ISSUED_AT_TS,
    build_autonomous_ap2_bundle,
    build_direct_ap2_bundle,
    default_concert_ticket_line_item,
    default_synthetic_keys,
    export_public_jwk_dict,
    tamper_jwt_payload,
)
from payguard_ap2.verification import verify_ap2_request


def test_valid_direct_bundle_with_payment_receipt() -> None:
    bundle = build_direct_ap2_bundle(include_receipt=True, is_payment_receipt=True)
    resp = verify_ap2_request(bundle)
    assert resp.verified is True, resp.error_detail
    assert resp.error_codes == []
    assert resp.extracted_evidence is not None
    ev = resp.extracted_evidence
    assert ev.flow_mode == "DIRECT"
    assert ev.checkout_mandate_vct == "mandate.checkout.1"
    assert ev.payment_mandate_vct == "mandate.payment.1"
    assert ev.open_checkout_mandate_vct is None
    assert ev.open_payment_mandate_vct is None
    assert ev.checkout_currency == "INR"
    assert ev.payment_currency == "INR"
    assert ev.checkout_subtotal_minor == 100_000
    assert ev.checkout_total_minor == 100_000
    assert ev.payment_amount_minor == 100_000
    assert ev.computed_checkout_hash == ev.closed_checkout_hash == ev.payment_transaction_id
    assert ev.receipt_verified is True
    assert ev.receipt_reference is not None


def test_valid_direct_bundle_with_checkout_receipt() -> None:
    bundle = build_direct_ap2_bundle(include_receipt=True, is_payment_receipt=False)
    resp = verify_ap2_request(bundle)
    assert resp.verified is True, resp.error_detail
    assert resp.extracted_evidence is not None
    assert resp.extracted_evidence.receipt_verified is True


def test_valid_autonomous_bundle_with_receipt() -> None:
    bundle = build_autonomous_ap2_bundle(include_receipt=True, is_payment_receipt=True)
    resp = verify_ap2_request(bundle)
    assert resp.verified is True, resp.error_detail
    assert resp.error_codes == []
    assert resp.extracted_evidence is not None
    ev = resp.extracted_evidence
    assert ev.flow_mode == "AUTONOMOUS"
    assert ev.open_checkout_mandate_vct == "mandate.checkout.open.1"
    assert ev.checkout_mandate_vct == "mandate.checkout.1"
    assert ev.open_payment_mandate_vct == "mandate.payment.open.1"
    assert ev.payment_mandate_vct == "mandate.payment.1"
    assert ev.open_checkout_sd_hash is not None
    assert ev.open_checkout_sd_hash == ev.open_payment_conditional_tx_id
    assert ev.bound_agent_jwk_thumbprint is not None
    assert ev.open_payment_max_amount_minor == 160_000
    assert ev.open_payment_currency == "INR"
    assert ev.receipt_verified is True


def test_invalid_mandate_structure_rejected() -> None:
    bundle = build_autonomous_ap2_bundle()
    bad = bundle.model_copy(
        update={
            "artifacts": bundle.artifacts.model_copy(
                update={"checkout_mandate_token": "not-a-valid-sd-jwt"}
            )
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_MANDATE_STRUCTURE" in resp.error_codes


def test_direct_mode_rejects_delegation_chain() -> None:
    auto = build_autonomous_ap2_bundle()
    bad = auto.model_copy(update={"flow_mode": "DIRECT"})
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_MANDATE_STRUCTURE" in resp.error_codes


def test_invalid_signature_on_checkout_jwt_rejected() -> None:
    keys = default_synthetic_keys()
    bundle = build_autonomous_ap2_bundle(merchant_key=keys["attacker"])
    bad = bundle.model_copy(
        update={
            "trusted_keys": bundle.trusted_keys.model_copy(
                update={"merchant_public_jwk": export_public_jwk_dict(keys["merchant_amazon_in"])}
            )
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_SIGNATURE" in resp.error_codes


def test_invalid_signature_on_mandate_chain_rejected() -> None:
    keys = default_synthetic_keys()
    bundle = build_autonomous_ap2_bundle()
    bad = bundle.model_copy(
        update={
            "trusted_keys": bundle.trusted_keys.model_copy(
                update={"user_issuer_public_jwk": export_public_jwk_dict(keys["attacker"])}
            )
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_SIGNATURE" in resp.error_codes


def test_missing_merchant_key_fails_closed() -> None:
    bundle = build_direct_ap2_bundle()
    bad = bundle.model_copy(
        update={
            "trusted_keys": bundle.trusted_keys.model_copy(update={"merchant_public_jwk": None})
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "MERCHANT_KEY_MISSING" in resp.error_codes


def test_private_jwk_rejected_in_trusted_keys() -> None:
    keys = default_synthetic_keys()
    private_dict = json.loads(keys["user"].export())
    bundle = build_direct_ap2_bundle()
    bad = bundle.model_copy(
        update={
            "trusted_keys": bundle.trusted_keys.model_copy(
                update={"user_issuer_public_jwk": private_dict}
            )
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_TRUSTED_KEY" in resp.error_codes


def test_expired_mandate_rejected() -> None:
    bundle = build_autonomous_ap2_bundle(
        issued_at_unix_ts=BASE_ISSUED_AT_TS,
        expires_at_unix_ts=BASE_ISSUED_AT_TS + 300,
        evaluation_unix_ts=BASE_EVAL_TS,
    )
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "MANDATE_EXPIRED" in resp.error_codes


def test_future_iat_mandate_rejected() -> None:
    bundle = build_direct_ap2_bundle(
        issued_at_unix_ts=BASE_EVAL_TS + 600,
        expires_at_unix_ts=BASE_EVAL_TS + 3600,
        evaluation_unix_ts=BASE_EVAL_TS,
    )
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "MANDATE_EXPIRED" in resp.error_codes


def test_incorrect_checkout_hash_rejected() -> None:
    bundle = build_autonomous_ap2_bundle(override_closed_checkout_hash="WRONG_CHECKOUT_HASH")
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "CHECKOUT_HASH_MISMATCH" in resp.error_codes


def test_incorrect_agent_key_binding_rejected() -> None:
    keys = default_synthetic_keys()
    bundle = build_autonomous_ap2_bundle(
        agent_signing_key=keys["agent_001"],
        expected_agent_key=keys["agent_002"],
    )
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "KEY_BINDING_MISMATCH" in resp.error_codes


def test_wrong_audience_or_nonce_rejected() -> None:
    bundle = build_autonomous_ap2_bundle()
    bad_aud = bundle.model_copy(update={"expected_audience_checkout": "wrong.audience"})
    resp_aud = verify_ap2_request(bad_aud)
    assert resp_aud.verified is False
    assert "KEY_BINDING_MISMATCH" in resp_aud.error_codes

    bad_nonce = bundle.model_copy(update={"expected_nonce_payment": "wrong-nonce"})
    resp_nonce = verify_ap2_request(bad_nonce)
    assert resp_nonce.verified is False
    assert "KEY_BINDING_MISMATCH" in resp_nonce.error_codes


def test_incorrect_mandate_linkage_payment_reference_rejected() -> None:
    bundle = build_autonomous_ap2_bundle(override_conditional_tx_id="UNLINKED_OPEN_CHECKOUT_HASH")
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "MANDATE_LINKAGE_MISMATCH" in resp.error_codes


def test_incorrect_mandate_linkage_payment_tx_id_rejected() -> None:
    bundle = build_autonomous_ap2_bundle(override_payment_tx_id="WRONG_PAYMENT_TX_ID")
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "MANDATE_LINKAGE_MISMATCH" in resp.error_codes


def test_unsupported_mandate_version_rejected() -> None:
    keys = default_synthetic_keys()
    user_key = keys["user"]

    from pydantic import BaseModel

    class UnsupportedMandateV2(BaseModel):
        vct: str = "mandate.checkout.2"
        checkout_jwt: str = "a.b.c"
        checkout_hash: str = "abc"

    bad_tok = MandateClient().create(payloads=[UnsupportedMandateV2()], issuer_key=user_key)
    bundle = build_direct_ap2_bundle()
    bad = bundle.model_copy(
        update={
            "artifacts": bundle.artifacts.model_copy(update={"checkout_mandate_token": bad_tok})
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "UNSUPPORTED_MANDATE_VERSION" in resp.error_codes


def test_tampered_checkout_jwt_rejected() -> None:
    bundle = build_autonomous_ap2_bundle()
    tampered_jwt = tamper_jwt_payload(
        bundle.artifacts.checkout_jwt,
        "totals",
        [
            {"type": "subtotal", "amount": 150_000},
            {"type": "total", "amount": 150_000},
        ],
    )
    bad = bundle.model_copy(
        update={"artifacts": bundle.artifacts.model_copy(update={"checkout_jwt": tampered_jwt})}
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert "INVALID_SIGNATURE" in resp.error_codes


def test_tampered_sd_jwt_disclosure_rejected() -> None:
    bundle = build_autonomous_ap2_bundle()
    # Flip a disclosure inside the payment chain without updating digests or signatures.
    parts = bundle.artifacts.payment_mandate_token.split("~")
    mutated = False
    for idx in range(1, len(parts)):
        seg = parts[idx]
        if not seg or "." in seg:
            continue
        padded = seg + "=" * (-len(seg) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if (
            isinstance(decoded, list)
            and len(decoded) == 2
            and isinstance(decoded[1], dict)
            and decoded[1].get("vct") == "mandate.payment.1"
        ):
            decoded[1]["payment_amount"]["amount"] = 100
            parts[idx] = b64url_encode(json.dumps(decoded).encode("utf-8"))
            mutated = True
            break
    assert mutated
    bad = bundle.model_copy(
        update={
            "artifacts": bundle.artifacts.model_copy(
                update={"payment_mandate_token": "~".join(parts)}
            )
        }
    )
    resp = verify_ap2_request(bad)
    assert resp.verified is False
    assert len(resp.error_codes) >= 1


def test_invalid_receipt_reference_rejected() -> None:
    bundle = build_autonomous_ap2_bundle(
        include_receipt=True,
        is_payment_receipt=True,
        override_receipt_reference="WRONG_CLOSED_LEAF_HASH",
    )
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "INVALID_RECEIPT_REFERENCE" in resp.error_codes


def test_autonomous_open_constraint_violation_rejected() -> None:
    # Checkout merchant is Flipkart, but OpenCheckoutMandate allows Amazon India only.
    bundle = build_autonomous_ap2_bundle(
        merchant=Merchant(
            id="MERCHANT_AMAZON_IN", name="Amazon India", website="https://amazon.in"
        ),
        line_items=[default_concert_ticket_line_item(quantity=2, unit_price_minor=90_000)],
        open_amount_max_minor=160_000,
    )
    resp = verify_ap2_request(bundle)
    assert resp.verified is False
    assert "CONSTRAINT_VIOLATION" in resp.error_codes
