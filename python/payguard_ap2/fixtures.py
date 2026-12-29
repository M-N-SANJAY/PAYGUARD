"""Deterministic synthetic test key derivation and official AP2 fixture builders.

All keys produced here are synthetic EC P-256 test keys derived from public labels.
They must never be used in production or for real payment credentials.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_checkout_mandate import (
    AllowedMerchants,
    LineItemRequirements,
    LineItems,
    OpenCheckoutMandate,
)
from ap2.sdk.generated.open_checkout_mandate import Item as MandateItem
from ap2.sdk.generated.open_payment_mandate import (
    AllowedPayees,
    AmountRange,
    OpenPaymentMandate,
    PaymentReference,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.checkout import Checkout, Status
from ap2.sdk.generated.types.item import Item
from ap2.sdk.generated.types.line_item import LineItem
from ap2.sdk.generated.types.link import Link
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.generated.types.total import Total
from ap2.sdk.jwt_helper import create_jwt
from ap2.sdk.mandate import MandateClient
from ap2.sdk.receipt_wrapper import ReceiptClient
from ap2.sdk.sdjwt import common as sdjwt_common
from ap2.sdk.utils import b64url_encode, compute_sha256_b64url
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK

from payguard_ap2.contracts import (
    CONTRACT_VERSION,
    Ap2ArtifactsPayload,
    Ap2VerificationRequest,
    TrustedKeysPayload,
)

# SECP256R1 curve order (FIPS 186-4 / SEC 2).
_P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)

# Deterministic timestamps matching Rust MISSION_001 fixtures:
# Valid window: 2026-05-01T10:00:00Z .. 2026-05-01T14:00:00Z
BASE_ISSUED_AT_TS = 1_777_629_900
BASE_EVAL_TS = 1_777_633_200
BASE_EXPIRES_AT_TS = 1_777_644_000


def derive_synthetic_ec_jwk(seed_label: str, kid: str) -> JWK:
    """Derive a deterministic synthetic EC P-256 JWK private key for testing."""
    digest = hashlib.sha256(
        b"PAYGUARD_SYNTHETIC_TEST_KEY_V1:" + seed_label.encode("utf-8")
    ).digest()
    scalar = (int.from_bytes(digest, "big") % (_P256_ORDER - 1)) + 1
    private_key = ec.derive_private_key(scalar, ec.SECP256R1())
    jwk_dict = json.loads(JWK.from_pyca(private_key).export())
    jwk_dict["kid"] = kid
    return JWK.from_json(json.dumps(jwk_dict))


def export_public_jwk_dict(key: JWK) -> dict[str, Any]:
    """Export the public portion of a JWK as a JSON dictionary."""
    public_dict: dict[str, Any] = json.loads(key.export_public())
    return public_dict


def canonical_ec_jwk_fingerprint(jwk_dict: Mapping[str, Any]) -> str:
    """Compute a deterministic fingerprint shared with the Rust core.

    Formula: ``base64url_nopad(sha256(f"{crv}:{kty}:{x}:{y}"))``.
    Rejects non-EC P-256 keys or dictionaries containing a private scalar ``d``.
    """
    if "d" in jwk_dict:
        raise ValueError("Public JWK must not contain private scalar 'd'")
    kty = jwk_dict.get("kty")
    crv = jwk_dict.get("crv")
    x = jwk_dict.get("x")
    y = jwk_dict.get("y")
    if kty != "EC" or crv != "P-256" or not isinstance(x, str) or not isinstance(y, str):
        raise ValueError("Expected an EC P-256 public JWK with string x/y coordinates")
    if not x or not y:
        raise ValueError("EC P-256 public JWK x/y coordinates must be non-empty")
    canonical = f"{crv}:{kty}:{x}:{y}"
    return compute_sha256_b64url(canonical)


def build_signed_checkout_jwt(
    *,
    merchant_key: JWK,
    merchant: Merchant,
    checkout_id: str,
    currency: str,
    line_items: list[LineItem],
    tax_minor: int = 0,
    fulfillment_minor: int = 0,
    fee_minor: int = 0,
    discount_minor: int = 0,
    status: Status = Status.ready_for_complete,
) -> str:
    """Build and ES256-sign a UCP/AP2 Checkout JWT using the merchant's key."""
    subtotal = sum(li.item.price * li.quantity for li in line_items)
    totals: list[Total] = [Total(type="subtotal", amount=subtotal, display_text="Items subtotal")]
    if tax_minor > 0:
        totals.append(Total(type="tax", amount=tax_minor, display_text="GST / Tax"))
    if fulfillment_minor > 0:
        totals.append(
            Total(type="fulfillment", amount=fulfillment_minor, display_text="Delivery / Handling")
        )
    if fee_minor > 0:
        totals.append(Total(type="fee", amount=fee_minor, display_text="Convenience fee"))
    if discount_minor > 0:
        totals.append(Total(type="discount", amount=-discount_minor, display_text="Discount"))

    grand_total = subtotal + tax_minor + fulfillment_minor + fee_minor - discount_minor
    totals.append(Total(type="total", amount=grand_total, display_text="Final payable total"))

    checkout = Checkout(
        id=checkout_id,
        merchant=merchant,
        line_items=line_items,
        status=status,
        currency=currency,
        totals=totals,
        links=[
            Link(type="privacy_policy", url=f"{merchant.website or 'https://example.in'}/privacy"),
            Link(type="terms_of_service", url=f"{merchant.website or 'https://example.in'}/terms"),
        ],
    )
    # Quirk 6: serialize AnyUrl and Enum via Pydantic JSON mode before create_jwt.
    payload_dict = json.loads(checkout.model_dump_json(exclude_none=True))
    kid = json.loads(merchant_key.export()).get("kid")
    header: dict[str, Any] = {"alg": "ES256", "typ": "JWT"}
    if kid:
        header["kid"] = kid
    return create_jwt(header, payload_dict, merchant_key)


def default_concert_ticket_line_item(
    sku: str = "TKT-CONCERT-STD",
    title: str = "Concert Ticket Standard",
    quantity: int = 2,
    unit_price_minor: int = 50_000,
    line_item_id: str = "line_1",
) -> LineItem:
    """Create a standard UCP LineItem representing concert tickets in INR paise."""
    line_total = unit_price_minor * quantity
    return LineItem(
        id=line_item_id,
        item=Item(id=sku, title=title, price=unit_price_minor),
        quantity=quantity,
        totals=[
            Total(type="subtotal", amount=line_total),
            Total(type="total", amount=line_total),
        ],
    )


def default_synthetic_keys() -> dict[str, JWK]:
    """Return the shared set of deterministic synthetic keys for fixtures and tests."""
    return {
        "user": derive_synthetic_ec_jwk("user-trusted-surface", "user-issuer-key-1"),
        "agent_001": derive_synthetic_ec_jwk("agent-001", "agent-001-key-1"),
        "agent_002": derive_synthetic_ec_jwk("agent-002", "agent-002-key-1"),
        "merchant_amazon_in": derive_synthetic_ec_jwk("merchant-amazon-in", "merchant-amazon-in-1"),
        "merchant_flipkart": derive_synthetic_ec_jwk("merchant-flipkart", "merchant-flipkart-1"),
        "merchant_stagepass_in": derive_synthetic_ec_jwk(
            "merchant-stagepass-in", "merchant-stagepass-in-1"
        ),
        "merchant_metroevents_in": derive_synthetic_ec_jwk(
            "merchant-metroevents-in", "merchant-metroevents-in-1"
        ),
        "receipt_issuer": derive_synthetic_ec_jwk("receipt-issuer", "receipt-issuer-key-1"),
        "attacker": derive_synthetic_ec_jwk("attacker", "attacker-key-1"),
    }


def _default_merchant_amazon() -> Merchant:
    return Merchant(
        id="MERCHANT_AMAZON_IN",
        name="Amazon India",
        website="https://amazon.in",
    )


def _default_payment_instrument() -> PaymentInstrument:
    return PaymentInstrument(
        id="pi_upi_demo_001",
        type="UPI",
        description="Synthetic demo UPI handle",
    )


def _sign_receipt_jwt(
    *,
    receipt_issuer_key: JWK,
    mandate_token: str,
    payment_mandate: PaymentMandate | None = None,
    merchant_id: str = "MERCHANT_AMAZON_IN",
    order_id: str = "ORD_001",
    is_payment_receipt: bool = True,
    override_reference: str | None = None,
) -> str:
    receipt_client = ReceiptClient()
    closed_leaf = MandateClient().get_closed_mandate_jwt(mandate_token)
    reference = (
        override_reference if override_reference is not None else compute_sha256_b64url(closed_leaf)
    )
    if is_payment_receipt:
        if payment_mandate is None:
            raise ValueError("payment_mandate required for payment receipt")
        receipt = receipt_client.create_payment_receipt(payment_mandate, reference)
    else:
        receipt = receipt_client.create_checkout_receipt(merchant_id, reference, order_id)
    payload = receipt.model_dump(exclude_none=True)
    header = {"alg": "ES256", "typ": "JWT", "kid": "receipt-issuer-key-1"}
    return create_jwt(header, payload, receipt_issuer_key)


def build_direct_ap2_bundle(
    *,
    request_id: str = "req-direct-001",
    tx_id: str = "TX_AP2_DIRECT_001",
    checkout_id: str = "chk_direct_001",
    merchant: Merchant | None = None,
    payee: Merchant | None = None,
    currency: str = "INR",
    line_items: list[LineItem] | None = None,
    tax_minor: int = 0,
    fulfillment_minor: int = 0,
    fee_minor: int = 0,
    discount_minor: int = 0,
    issued_at_unix_ts: int = BASE_ISSUED_AT_TS,
    expires_at_unix_ts: int = BASE_EXPIRES_AT_TS,
    evaluation_unix_ts: int = BASE_EVAL_TS,
    include_receipt: bool = True,
    is_payment_receipt: bool = True,
    override_receipt_reference: str | None = None,
) -> Ap2VerificationRequest:
    """Build a valid Human-Present (Direct) AP2 verification request bundle."""
    keys = default_synthetic_keys()
    user_key = keys["user"]
    merchant_key = keys["merchant_amazon_in"]
    receipt_key = keys["receipt_issuer"]

    chosen_merchant = merchant or _default_merchant_amazon()
    chosen_payee = payee or Merchant(
        id="PAYEE_AMAZON_IN_001",
        name=chosen_merchant.name,
        website=chosen_merchant.website,
    )
    items = line_items or [default_concert_ticket_line_item()]
    checkout_jwt = build_signed_checkout_jwt(
        merchant_key=merchant_key,
        merchant=chosen_merchant,
        checkout_id=checkout_id,
        currency=currency,
        line_items=items,
        tax_minor=tax_minor,
        fulfillment_minor=fulfillment_minor,
        fee_minor=fee_minor,
        discount_minor=discount_minor,
    )
    checkout_hash = compute_sha256_b64url(checkout_jwt)
    grand_total = (
        sum(li.item.price * li.quantity for li in items)
        + tax_minor
        + fulfillment_minor
        + fee_minor
        - discount_minor
    )

    client = MandateClient()
    closed_checkout = CheckoutMandate(
        checkout_jwt=checkout_jwt,
        checkout_hash=checkout_hash,
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )
    closed_payment = PaymentMandate(
        transaction_id=checkout_hash,
        payee=chosen_payee,
        payment_amount=Amount(amount=grand_total, currency=currency),
        payment_instrument=_default_payment_instrument(),
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )
    checkout_token = client.create(payloads=[closed_checkout], issuer_key=user_key)
    payment_token = client.create(payloads=[closed_payment], issuer_key=user_key)

    receipt_jwt: str | None = None
    if include_receipt:
        target_token = payment_token if is_payment_receipt else checkout_token
        receipt_jwt = _sign_receipt_jwt(
            receipt_issuer_key=receipt_key,
            mandate_token=target_token,
            payment_mandate=closed_payment,
            merchant_id=chosen_merchant.id,
            order_id=checkout_id,
            is_payment_receipt=is_payment_receipt,
            override_reference=override_receipt_reference,
        )

    return Ap2VerificationRequest(
        contract_version=CONTRACT_VERSION,
        request_id=request_id,
        tx_id=tx_id,
        evaluation_unix_ts=evaluation_unix_ts,
        flow_mode="DIRECT",
        trusted_keys=TrustedKeysPayload(
            user_issuer_public_jwk=export_public_jwk_dict(user_key),
            merchant_public_jwk=export_public_jwk_dict(merchant_key),
            receipt_issuer_public_jwk=export_public_jwk_dict(receipt_key)
            if include_receipt
            else None,
        ),
        artifacts=Ap2ArtifactsPayload(
            checkout_mandate_token=checkout_token,
            payment_mandate_token=payment_token,
            checkout_jwt=checkout_jwt,
            receipt_jwt=receipt_jwt,
            is_payment_receipt=is_payment_receipt,
        ),
    )


def build_autonomous_ap2_bundle(
    *,
    request_id: str = "req-auto-001",
    tx_id: str = "TX_AP2_AUTO_001",
    checkout_id: str = "chk_auto_001",
    merchant: Merchant | None = None,
    payee: Merchant | None = None,
    merchant_key: JWK | None = None,
    agent_signing_key: JWK | None = None,
    expected_agent_key: JWK | None = None,
    currency: str = "INR",
    line_items: list[LineItem] | None = None,
    acceptable_skus: list[MandateItem] | None = None,
    required_quantity: int | None = None,
    open_amount_max_minor: int = 160_000,
    open_amount_currency: str | None = None,
    tax_minor: int = 0,
    fulfillment_minor: int = 0,
    fee_minor: int = 0,
    discount_minor: int = 0,
    issued_at_unix_ts: int = BASE_ISSUED_AT_TS,
    expires_at_unix_ts: int = BASE_EXPIRES_AT_TS,
    evaluation_unix_ts: int = BASE_EVAL_TS,
    aud_checkout: str = "payguard.merchant.amazon.in",
    nonce_checkout: str = "nonce-chk-001",
    aud_payment: str = "payguard.credential-provider",
    nonce_payment: str = "nonce-pay-001",
    override_conditional_tx_id: str | None = None,
    override_closed_checkout_hash: str | None = None,
    override_payment_tx_id: str | None = None,
    include_receipt: bool = True,
    is_payment_receipt: bool = True,
    override_receipt_reference: str | None = None,
) -> Ap2VerificationRequest:
    """Build a valid Human-Not-Present (Autonomous) AP2 verification bundle."""
    keys = default_synthetic_keys()
    user_key = keys["user"]
    chosen_agent_key = agent_signing_key or keys["agent_001"]
    chosen_expected_agent_key = expected_agent_key or keys["agent_001"]
    chosen_merchant_key = merchant_key or keys["merchant_amazon_in"]
    receipt_key = keys["receipt_issuer"]

    chosen_merchant = merchant or _default_merchant_amazon()
    chosen_payee = payee or Merchant(
        id="PAYEE_AMAZON_IN_001",
        name=chosen_merchant.name,
        website=chosen_merchant.website,
    )
    items = line_items or [default_concert_ticket_line_item()]
    checkout_jwt = build_signed_checkout_jwt(
        merchant_key=chosen_merchant_key,
        merchant=chosen_merchant,
        checkout_id=checkout_id,
        currency=currency,
        line_items=items,
        tax_minor=tax_minor,
        fulfillment_minor=fulfillment_minor,
        fee_minor=fee_minor,
        discount_minor=discount_minor,
    )
    checkout_hash = compute_sha256_b64url(checkout_jwt)
    grand_total = (
        sum(li.item.price * li.quantity for li in items)
        + tax_minor
        + fulfillment_minor
        + fee_minor
        - discount_minor
    )
    total_qty = (
        required_quantity if required_quantity is not None else sum(li.quantity for li in items)
    )
    allowed_items = acceptable_skus or [
        MandateItem(id=li.item.id, title=li.item.title) for li in items
    ]
    agent_pub_cnf = {"jwk": export_public_jwk_dict(chosen_agent_key)}

    client = MandateClient()

    open_checkout = OpenCheckoutMandate(
        constraints=[
            AllowedMerchants(allowed=[chosen_merchant]),
            LineItems(
                items=[
                    LineItemRequirements(
                        id="req_concert_tickets",
                        acceptable_items=allowed_items,
                        quantity=total_qty,
                    )
                ]
            ),
        ],
        cnf=agent_pub_cnf,
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )
    open_checkout_token = client.create(payloads=[open_checkout], issuer_key=user_key)
    open_checkout_sd_hash = sdjwt_common.compute_sd_hash(
        sdjwt_common.parse_token(open_checkout_token)
    )

    conditional_tx_id = (
        override_conditional_tx_id
        if override_conditional_tx_id is not None
        else open_checkout_sd_hash
    )
    open_payment = OpenPaymentMandate(
        constraints=[
            AmountRange(
                currency=open_amount_currency or currency,
                min=0,
                max=open_amount_max_minor,
            ),
            AllowedPayees(allowed=[chosen_payee]),
            PaymentReference(conditional_transaction_id=conditional_tx_id),
        ],
        cnf=agent_pub_cnf,
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )
    open_payment_token = client.create(payloads=[open_payment], issuer_key=user_key)

    closed_checkout = CheckoutMandate(
        checkout_jwt=checkout_jwt,
        checkout_hash=override_closed_checkout_hash or checkout_hash,
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )
    closed_payment = PaymentMandate(
        transaction_id=override_payment_tx_id or checkout_hash,
        payee=chosen_payee,
        payment_amount=Amount(amount=grand_total, currency=currency),
        payment_instrument=_default_payment_instrument(),
        iat=issued_at_unix_ts,
        exp=expires_at_unix_ts,
    )

    # Quirk 2: kb_sd_jwt.create reads time.time() directly; patch it so fixture iat is fixed.
    with patch("ap2.sdk.sdjwt.kb_sd_jwt.time.time", return_value=float(issued_at_unix_ts)):
        checkout_chain = client.present(
            holder_key=chosen_agent_key,
            mandate_token=open_checkout_token,
            payloads=[closed_checkout],
            aud=aud_checkout,
            nonce=nonce_checkout,
        )
        payment_chain = client.present(
            holder_key=chosen_agent_key,
            mandate_token=open_payment_token,
            payloads=[closed_payment],
            aud=aud_payment,
            nonce=nonce_payment,
        )

    receipt_jwt: str | None = None
    if include_receipt:
        target_token = payment_chain if is_payment_receipt else checkout_chain
        receipt_jwt = _sign_receipt_jwt(
            receipt_issuer_key=receipt_key,
            mandate_token=target_token,
            payment_mandate=closed_payment,
            merchant_id=chosen_merchant.id,
            order_id=checkout_id,
            is_payment_receipt=is_payment_receipt,
            override_reference=override_receipt_reference,
        )

    return Ap2VerificationRequest(
        contract_version=CONTRACT_VERSION,
        request_id=request_id,
        tx_id=tx_id,
        evaluation_unix_ts=evaluation_unix_ts,
        flow_mode="AUTONOMOUS",
        expected_audience_checkout=aud_checkout,
        expected_nonce_checkout=nonce_checkout,
        expected_audience_payment=aud_payment,
        expected_nonce_payment=nonce_payment,
        trusted_keys=TrustedKeysPayload(
            user_issuer_public_jwk=export_public_jwk_dict(user_key),
            expected_agent_public_jwk=export_public_jwk_dict(chosen_expected_agent_key),
            merchant_public_jwk=export_public_jwk_dict(chosen_merchant_key),
            receipt_issuer_public_jwk=export_public_jwk_dict(receipt_key)
            if include_receipt
            else None,
        ),
        artifacts=Ap2ArtifactsPayload(
            checkout_mandate_token=checkout_chain,
            payment_mandate_token=payment_chain,
            checkout_jwt=checkout_jwt,
            receipt_jwt=receipt_jwt,
            is_payment_receipt=is_payment_receipt,
        ),
    )


def tamper_jwt_payload(compact_jwt: str, field: str, new_value: Any) -> str:
    """Mutate a single field inside a compact JWT payload without re-signing."""
    header_b64, payload_b64, sig_b64 = compact_jwt.split(".")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    import base64

    payload_obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    payload_obj[field] = new_value
    mutated_b64 = b64url_encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    return f"{header_b64}.{mutated_b64}.{sig_b64}"


def write_standard_ap2_fixtures(output_dir: Path) -> list[Path]:
    """Generate deterministic official-schema AP2 fixture JSON bundles."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    keys = default_synthetic_keys()

    direct = build_direct_ap2_bundle()
    direct_path = output_dir / "valid_direct_bundle.json"
    direct_path.write_text(direct.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(direct_path)

    autonomous = build_autonomous_ap2_bundle()
    auto_path = output_dir / "valid_autonomous_bundle.json"
    auto_path.write_text(autonomous.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(auto_path)

    # Tampered checkout_jwt (amount raised from 100000 to 150000 without re-signing).
    tampered_dict = autonomous.model_dump()
    orig_totals = [
        {"type": "subtotal", "amount": 150_000, "display_text": "Tampered subtotal"},
        {"type": "total", "amount": 150_000, "display_text": "Tampered total"},
    ]
    tampered_dict["request_id"] = "req-auto-tampered-001"
    tampered_dict["tx_id"] = "TX_AP2_TAMPERED_001"
    tampered_dict["artifacts"]["checkout_jwt"] = tamper_jwt_payload(
        autonomous.artifacts.checkout_jwt, "totals", orig_totals
    )
    tampered_path = output_dir / "tampered_autonomous_bundle.json"
    tampered_path.write_text(
        json.dumps(tampered_dict, indent=2) + "\n",
        encoding="utf-8",
    )
    written.append(tampered_path)

    # Autonomous bundle with valid signature, 4% price drift (104000 vs expected 100000).
    drift_auto = build_autonomous_ap2_bundle(
        request_id="req-auto-drift-001",
        tx_id="TX_AP2_DRIFT_001",
        checkout_id="chk_auto_drift_001",
        line_items=[default_concert_ticket_line_item(quantity=2, unit_price_minor=52_000)],
        open_amount_max_minor=160_000,
    )
    drift_path = output_dir / "valid_autonomous_drift_bundle.json"
    drift_path.write_text(drift_auto.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(drift_path)

    # Autonomous bundle where AP2 OpenPaymentMandate allows ₹2,500 but PAYGUARD Mission caps ₹1,600.
    over_mission = build_autonomous_ap2_bundle(
        request_id="req-auto-over-mission-001",
        tx_id="TX_AP2_OVER_MISSION_001",
        checkout_id="chk_auto_over_mission_001",
        line_items=[default_concert_ticket_line_item(quantity=2, unit_price_minor=90_000)],
        open_amount_max_minor=250_000,
    )
    over_mission_path = output_dir / "valid_autonomous_over_mission_bundle.json"
    over_mission_path.write_text(over_mission.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(over_mission_path)

    # Expired autonomous bundle (evaluation_unix_ts past exp).
    expired_auto = build_autonomous_ap2_bundle(
        request_id="req-auto-expired-001",
        tx_id="TX_AP2_EXPIRED_001",
        checkout_id="chk_auto_expired_001",
        issued_at_unix_ts=BASE_ISSUED_AT_TS,
        expires_at_unix_ts=BASE_ISSUED_AT_TS + 600,
        evaluation_unix_ts=BASE_EVAL_TS,
    )
    expired_path = output_dir / "expired_autonomous_bundle.json"
    expired_path.write_text(expired_auto.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(expired_path)

    # Key-binding mismatch (open mandate bound to agent_001, Rust expects agent_002).
    bad_key_auto = build_autonomous_ap2_bundle(
        request_id="req-auto-bad-key-001",
        tx_id="TX_AP2_BAD_KEY_001",
        checkout_id="chk_auto_bad_key_001",
        agent_signing_key=keys["agent_001"],
        expected_agent_key=keys["agent_002"],
    )
    bad_key_path = output_dir / "mismatched_key_autonomous_bundle.json"
    bad_key_path.write_text(bad_key_auto.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written.append(bad_key_path)

    return written
