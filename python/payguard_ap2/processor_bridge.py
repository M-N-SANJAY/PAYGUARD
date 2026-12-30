"""Adapter bridging Google AP2 sample payment processors to PAYGUARD.

This module sits inside PAYGUARD so the upstream Google AP2 repository only
needs a tiny, fail-closed hook at the payment-processor execution boundary.

Security invariants:
- Never sets any ``verified=true`` flag; always forwards raw verbatim signed AP2
  artifacts so PAYGUARD's Rust + Python verifier validates every signature, hash,
  version, key binding, and constraint independently.
- Never logs or transmits raw card PANs, DPANs, cryptograms, CVVs, or bearer tokens.
- Never claims a receipt is signed unless a genuine ES256 JWS signature was produced.
- Fails closed on any gateway error, unreachable host, or missing trust anchor.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ap2.sdk.generated.payment_receipt import PaymentReceipt
from ap2.sdk.jwt_helper import create_jwt
from ap2.sdk.utils import b64url_decode, compute_sha256_b64url
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from jwcrypto.jwk import JWK

from payguard_ap2.contracts import CONTRACT_VERSION
from payguard_ap2.gateway_client import (
    PayguardGatewayClient,
    PayguardGatewayConfig,
    PayguardGatewayError,
)


def is_payguard_enabled() -> bool:
    """Return True when PAYGUARD enforcement mode is explicitly enabled."""
    return os.environ.get("PAYGUARD_ENABLED", "").strip().lower() in ("1", "true", "yes")


def _strip_private_jwk_fields(jwk_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a clean EC P-256 public JWK without private scalar ``d``."""
    pub = {k: v for k, v in jwk_dict.items() if k in ("kty", "crv", "x", "y", "kid", "use", "alg")}
    if pub.get("kty") != "EC" or pub.get("crv") != "P-256" or not pub.get("x") or not pub.get("y"):
        raise ValueError("Trusted AP2 public JWK must be an EC P-256 key")
    return pub


def load_public_jwk_from_path(path: str | Path) -> dict[str, Any]:
    """Load an EC P-256 public JWK from a JSON JWK, PEM public key, or PEM private key."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"AP2 key file not found: {p}")
    raw = p.read_bytes()
    text = raw.decode("utf-8").strip()
    if text.startswith("{"):
        return _strip_private_jwk_fields(json.loads(text))
    if "BEGIN " in text and "PRIVATE KEY" in text:
        priv = load_pem_private_key(raw, password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError(f"Expected EC private key in {p}")
        pub_jwk = json.loads(JWK.from_pyca(priv.public_key()).export_public())
        return _strip_private_jwk_fields(pub_jwk)
    pub = load_pem_public_key(raw)
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError(f"Expected EC public key in {p}")
    pub_jwk = json.loads(JWK.from_pyca(pub).export_public())
    return _strip_private_jwk_fields(pub_jwk)


def sanitize_credential_reference(raw_credential: Any) -> str:
    """Convert a scoped payment credential into an opaque, non-secret SHA-256 reference.

    Raw card numbers, DPANs, tokens, and cryptograms are NEVER returned, logged,
    or transmitted to PAYGUARD.
    """
    if raw_credential is None:
        return "none"
    if isinstance(raw_credential, dict):
        cred_type = str(raw_credential.get("type", "credential")).lower().strip() or "credential"
        canon = json.dumps(raw_credential, sort_keys=True, separators=(",", ":"))
    else:
        cred_type = "token"
        canon = str(raw_credential)
    digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    return f"ap2_{cred_type}_ref_{digest}"


def _extract_closed_leaf_jwt(presentation_token: str) -> str:
    last_segment = presentation_token.rsplit("~~", maxsplit=1)[-1]
    return last_segment.split("~", maxsplit=1)[0]


def _decode_jwt_payload_untrusted(compact_jwt: str) -> dict[str, Any]:
    """Decode JWT payload strictly for building the routing envelope (NEVER trusted)."""
    parts = compact_jwt.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid compact JWT format")
    return json.loads(b64url_decode(parts[1]).decode("utf-8"))


def _extract_checkout_jwt_from_sdjwt_untrusted(checkout_mandate_token: str) -> str:
    """Locate verbatim ``checkout_jwt`` disclosure inside a CheckoutMandate SD-JWT or chain.

    This is used ONLY to forward the exact original ``checkout_jwt`` bytes inside
    ``ap2_bundle.artifacts.checkout_jwt``. PAYGUARD independently verifies both the
    merchant ES256 signature and the SD-JWT disclosure digest.
    """
    for segment in checkout_mandate_token.split("~~"):
        for part in segment.split("~")[1:]:
            if not part or "." in part:
                continue
            try:
                arr = json.loads(b64url_decode(part).decode("utf-8"))
            except Exception:
                continue
            if (
                isinstance(arr, list)
                and len(arr) == 3
                and arr[1] == "checkout_jwt"
                and isinstance(arr[2], str)
            ):
                return arr[2]
            if (
                isinstance(arr, list)
                and len(arr) >= 2
                and isinstance(arr[-1], dict)
                and isinstance(arr[-1].get("checkout_jwt"), str)
            ):
                return arr[-1]["checkout_jwt"]
    raise ValueError("Could not locate checkout_jwt disclosure inside CheckoutMandate SD-JWT")


def _build_routing_fields_from_checkout(
    checkout_jwt: str,
    *,
    expected_total_minor: int | None = None,
    override_merchant_id: str | None = None,
    override_payee_id: str | None = None,
    override_domain: str | None = None,
    override_currency: str | None = None,
) -> dict[str, Any]:
    """Extract untrusted routing/display fields from a Checkout JWT for PAYGUARD envelope."""
    payload = _decode_jwt_payload_untrusted(checkout_jwt)
    merchant_obj = payload.get("merchant") or {}
    merchant_id = override_merchant_id or str(merchant_obj.get("id") or "")
    payee_id = override_payee_id or merchant_id
    website = str(merchant_obj.get("website") or "")
    if override_domain:
        checkout_domain = override_domain
    elif website:
        parsed = urllib.parse.urlparse(website)
        checkout_domain = website if parsed.scheme else f"https://{website}"
    else:
        checkout_domain = ""

    currency = (override_currency or str(payload.get("currency") or "USD")).upper()

    line_items: list[dict[str, Any]] = []
    subtotal_minor = 0
    for li in payload.get("line_items") or []:
        item = li.get("item") or {}
        qty = int(li.get("quantity", 1))
        unit_price = int(item.get("price", 0))
        subtotal_minor += unit_price * qty
        line_items.append(
            {
                "item_id": str(item.get("id") or li.get("id") or "item"),
                "title": str(item.get("title") or item.get("id") or "Item"),
                "quantity": qty,
                "unit_price_paise": unit_price,
            }
        )

    tax_minor = 0
    shipping_minor = 0
    discount_minor = 0
    fees: list[dict[str, Any]] = []
    declared_subtotal: int | None = None
    declared_total: int | None = None

    for t in payload.get("totals") or []:
        t_type = str(t.get("type") or "").lower()
        amt = int(t.get("amount", 0))
        if t_type == "subtotal":
            declared_subtotal = amt
        elif t_type == "total":
            declared_total = amt
        elif t_type == "tax":
            tax_minor += amt
        elif t_type == "fulfillment":
            shipping_minor += amt
        elif t_type == "discount":
            discount_minor += abs(amt)
        else:
            fees.append(
                {
                    "label": str(t.get("display_text") or t_type or "fee"),
                    "amount_paise": amt,
                    "disclosed_upfront": True,
                }
            )

    items_subtotal = declared_subtotal if declared_subtotal is not None else subtotal_minor
    final_payable = (
        declared_total
        if declared_total is not None
        else items_subtotal + tax_minor + shipping_minor - discount_minor
    )
    quoted_minor = expected_total_minor if expected_total_minor is not None else final_payable

    return {
        "merchant_id": merchant_id,
        "payee_id": payee_id,
        "checkout_domain": checkout_domain,
        "currency": currency,
        "expected_total_minor": int(quoted_minor),
        "line_items": line_items,
        "price_breakdown": {
            "items_subtotal_paise": int(items_subtotal),
            "tax_paise": int(tax_minor),
            "shipping_paise": int(shipping_minor),
            "fees": fees,
            "discount_paise": int(discount_minor),
            "final_payable_paise": int(final_payable),
        },
        "checkout_hash": compute_sha256_b64url(checkout_jwt),
    }


def _sign_payment_receipt_jwt(receipt: PaymentReceipt, signing_key_path: str | Path) -> str:
    """Create a genuine ES256-signed AP2 PaymentReceipt JWT using the MPP's private JWK/PEM."""
    p = Path(signing_key_path)
    raw = p.read_bytes()
    text = raw.decode("utf-8").strip()
    if text.startswith("{"):
        jwk = JWK.from_json(text)
    else:
        priv = load_pem_private_key(raw, password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError("MPP signing key must be EC P-256")
        jwk_dict = json.loads(JWK.from_pyca(priv).export())
        jwk_dict.setdefault("kid", "merchant-payment-processor-key-1")
        jwk = JWK.from_json(json.dumps(jwk_dict))
    header: dict[str, Any] = {"alg": "ES256", "typ": "JWT"}
    if jwk.kid:
        header["kid"] = jwk.kid
    return create_jwt(header=header, payload=receipt.model_dump(), private_key=jwk)


@dataclass
class BridgeResult:
    """Normalized outcome returned to the AP2 payment processor role."""

    decision: str  # ALLOW | ASK_USER | BLOCK | ERROR
    state: str
    tx_id: str
    attempt_id: str = ""
    permit_id: str = ""
    provider_ref: str = ""
    capture_ref: str = ""
    provider_executed: bool = False
    ap2_verified: bool | None = None
    reason_codes: list[str] | None = None
    approval_url: str = ""
    payment_receipt: PaymentReceipt | None = None
    payment_receipt_jwt: str | None = None
    receipt_signed: bool = False
    is_idempotent_replay: bool = False
    error_message: str = ""

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "payguard_decision": self.decision,
            "payguard_state": self.state,
            "payguard_tx_id": self.tx_id,
            "payguard_permit_id": self.permit_id or None,
            "provider_executed": self.provider_executed,
            "ap2_verified": self.ap2_verified,
            "reason_codes": self.reason_codes or [],
            "approval_url": self.approval_url or None,
            "receipt_signed": self.receipt_signed,
            "is_idempotent_replay": self.is_idempotent_replay,
        }


def _resolve_tx_id(prefix: str, checkout_hash: str, explicit_tx_id: str | None) -> str:
    if explicit_tx_id and explicit_tx_id.strip():
        return explicit_tx_id.strip()
    safe_hash = "".join(c for c in checkout_hash if c.isalnum() or c in "_-")[:24]
    return f"{prefix}_{safe_hash}"


def _build_receipt_from_allow(
    *,
    pg_resp: dict[str, Any],
    payment_mandate_token: str,
    issuer: str,
    mpp_signing_key_path: str | None,
) -> tuple[PaymentReceipt, str | None, bool]:
    reference = compute_sha256_b64url(_extract_closed_leaf_jwt(payment_mandate_token))
    permit = pg_resp.get("permit") or {}
    payment_id = str(permit.get("permit_id") or pg_resp.get("tx_id") or uuid.uuid4().hex)
    psp_conf = str(pg_resp.get("provider_ref") or payment_id)
    net_conf = str(pg_resp.get("capture_ref") or psp_conf)
    receipt = PaymentReceipt(
        status="Success",
        iss=issuer or "payguard-controlled-mpp.local",
        iat=int(datetime.now(UTC).timestamp()),
        reference=reference,
        payment_id=payment_id,
        psp_confirmation_id=psp_conf,
        network_confirmation_id=net_conf,
    )
    if mpp_signing_key_path and Path(mpp_signing_key_path).exists():
        receipt_jwt = _sign_payment_receipt_jwt(receipt, mpp_signing_key_path)
        return receipt, receipt_jwt, True
    return receipt, None, False


def _build_error_receipt(
    *,
    payment_mandate_token: str,
    tx_id: str,
    error_code: str,
    error_description: str,
    issuer: str,
    mpp_signing_key_path: str | None,
) -> tuple[PaymentReceipt, str | None, bool]:
    reference = compute_sha256_b64url(_extract_closed_leaf_jwt(payment_mandate_token))
    receipt = PaymentReceipt(
        status="Error",
        iss=issuer or "payguard-controlled-mpp.local",
        iat=int(datetime.now(UTC).timestamp()),
        reference=reference,
        payment_id=tx_id,
        error=error_code,
        error_description=error_description[:500],
    )
    if mpp_signing_key_path and Path(mpp_signing_key_path).exists():
        receipt_jwt = _sign_payment_receipt_jwt(receipt, mpp_signing_key_path)
        return receipt, receipt_jwt, True
    return receipt, None, False


def _record_receipt_best_effort(
    client: PayguardGatewayClient,
    tx_id: str,
    receipt: PaymentReceipt,
    receipt_jwt: str | None,
    receipt_signed: bool,
) -> None:
    payload: dict[str, Any] = {
        "receipt_type": "PAYMENT_RECEIPT",
        "status": receipt.root.status,
        "reference": receipt.root.reference,
        "payment_id": receipt.root.payment_id,
        "issuer": receipt.root.iss,
        "issued_at_unix_ts": int(receipt.root.iat),
        "receipt_signed": bool(receipt_signed and receipt_jwt),
    }
    if receipt.root.status == "Success":
        payload["psp_confirmation_id"] = receipt.root.psp_confirmation_id
        payload["network_confirmation_id"] = receipt.root.network_confirmation_id
    else:
        payload["error_code"] = receipt.root.error
        payload["error_description"] = receipt.root.error_description
    if receipt_jwt:
        payload["receipt_jwt"] = receipt_jwt
    client.record_ap2_receipt(tx_id, payload)


def _load_bridge_env_defaults() -> tuple[
    PayguardGatewayClient,
    str,
    int,
    dict[str, Any],
    dict[str, Any],
    dict[str, Any] | None,
    str,
    str | None,
]:
    client = PayguardGatewayClient(PayguardGatewayConfig.from_env())
    mission_id = os.environ.get("PAYGUARD_MISSION_ID", "").strip()
    if not mission_id:
        raise ValueError("PAYGUARD_MISSION_ID is required when PAYGUARD_ENABLED=true")
    mission_version = int(os.environ.get("PAYGUARD_MISSION_VERSION", "1").strip())
    user_pub_path = os.environ.get("PAYGUARD_USER_PUBLIC_JWK_PATH", "") or os.environ.get(
        "AGENT_PROVIDER_PUBLIC_KEY_PATH", ""
    )
    merchant_pub_path = (
        os.environ.get("PAYGUARD_MERCHANT_PUBLIC_JWK_PATH", "")
        or os.environ.get("MERCHANT_PUBLIC_KEY_PATH", "")
        or os.environ.get("MERCHANT_SIGNING_KEY_PATH", "")
    )
    agent_ap2_pub_path = os.environ.get("PAYGUARD_AGENT_AP2_PUBLIC_JWK_PATH", "") or os.environ.get(
        "AGENT_PUBLIC_KEY_PATH", ""
    )
    if not user_pub_path:
        raise ValueError("PAYGUARD_USER_PUBLIC_JWK_PATH or AGENT_PROVIDER_PUBLIC_KEY_PATH required")
    if not merchant_pub_path:
        raise ValueError("PAYGUARD_MERCHANT_PUBLIC_JWK_PATH or MERCHANT_PUBLIC_KEY_PATH required")

    user_jwk = load_public_jwk_from_path(user_pub_path)
    merchant_jwk = load_public_jwk_from_path(merchant_pub_path)
    agent_ap2_jwk = (
        load_public_jwk_from_path(agent_ap2_pub_path)
        if agent_ap2_pub_path and Path(agent_ap2_pub_path).exists()
        else None
    )
    frontend_url = os.environ.get("PAYGUARD_FRONTEND_URL", "http://localhost:5173").rstrip("/")
    mpp_key_path = os.environ.get("MERCHANT_PAYMENT_PROCESSOR_SIGNING_KEY_PATH", "").strip() or None
    return (
        client,
        mission_id,
        mission_version,
        user_jwk,
        merchant_jwk,
        agent_ap2_jwk,
        frontend_url,
        mpp_key_path,
    )


def execute_ap2_payment_via_payguard(
    *,
    flow_mode: str,
    payment_mandate_token: str,
    checkout_mandate_token: str,
    checkout_jwt: str | None = None,
    raw_payment_credential: Any = None,
    expected_total_minor: int | None = None,
    expected_audience_checkout: str | None = None,
    expected_nonce_checkout: str | None = None,
    expected_audience_payment: str | None = None,
    expected_nonce_payment: str | None = None,
    ap2_context_id: str | None = None,
    ap2_task_id: str | None = None,
    tx_id: str | None = None,
    idempotency_key: str | None = None,
    approval_token: str | None = None,
    resume_pending: bool = False,
    auto_capture: bool = True,
    receipt_issuer: str = "payguard-controlled-mpp.local",
    override_merchant_id: str | None = None,
    override_payee_id: str | None = None,
    override_domain: str | None = None,
    override_currency: str | None = None,
    client: PayguardGatewayClient | None = None,
    mission_id: str | None = None,
    mission_version: int | None = None,
    user_public_jwk: dict[str, Any] | None = None,
    merchant_public_jwk: dict[str, Any] | None = None,
    agent_ap2_public_jwk: dict[str, Any] | None = None,
    frontend_url: str | None = None,
    mpp_signing_key_path: str | None = None,
    mandate_usage_context: dict[str, Any] | None = None,
) -> BridgeResult:
    """Execute an AP2 payment strictly through PAYGUARD's authorization & mock provider layer."""
    if flow_mode not in ("DIRECT", "AUTONOMOUS"):
        raise ValueError(f"Unsupported AP2 flow_mode: {flow_mode!r}")

    if client is None:
        (
            client,
            env_mission_id,
            env_mission_ver,
            env_user_jwk,
            env_merchant_jwk,
            env_agent_jwk,
            env_frontend_url,
            env_mpp_key_path,
        ) = _load_bridge_env_defaults()
        mission_id = mission_id or env_mission_id
        mission_version = mission_version if mission_version is not None else env_mission_ver
        user_public_jwk = user_public_jwk or env_user_jwk
        merchant_public_jwk = merchant_public_jwk or env_merchant_jwk
        agent_ap2_public_jwk = agent_ap2_public_jwk or env_agent_jwk
        frontend_url = frontend_url or env_frontend_url
        mpp_signing_key_path = mpp_signing_key_path or env_mpp_key_path
    else:
        frontend_url = (frontend_url or "http://localhost:5173").rstrip("/")
        mission_version = mission_version if mission_version is not None else 1

    if not mission_id or user_public_jwk is None or merchant_public_jwk is None:
        raise ValueError("mission_id, user_public_jwk, and merchant_public_jwk are required")

    resolved_checkout_jwt = checkout_jwt or _extract_checkout_jwt_from_sdjwt_untrusted(
        checkout_mandate_token
    )
    routing = _build_routing_fields_from_checkout(
        resolved_checkout_jwt,
        expected_total_minor=expected_total_minor,
        override_merchant_id=override_merchant_id,
        override_payee_id=override_payee_id,
        override_domain=override_domain,
        override_currency=override_currency,
    )
    checkout_hash = routing["checkout_hash"]
    prefix = "AP2_HP" if flow_mode == "DIRECT" else "AP2_HNP"
    resolved_tx_id = _resolve_tx_id(prefix, checkout_hash, tx_id)
    resolved_idem = idempotency_key or (
        f"{resolved_tx_id}:resume:{int(time.time() * 1000)}"
        if resume_pending
        else f"idem_{resolved_tx_id}"
    )

    trusted_keys: dict[str, Any] = {
        "user_issuer_public_jwk": _strip_private_jwk_fields(user_public_jwk),
        "expected_agent_public_jwk": (
            _strip_private_jwk_fields(agent_ap2_public_jwk)
            if agent_ap2_public_jwk is not None
            else None
        ),
        "merchant_public_jwk": _strip_private_jwk_fields(merchant_public_jwk),
        "receipt_issuer_public_jwk": None,
    }

    ap2_bundle: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "request_id": f"ap2req_{hashlib.sha256(resolved_idem.encode('utf-8')).hexdigest()[:16]}",
        "tx_id": resolved_tx_id,
        "evaluation_unix_ts": 0,  # Ignored & overwritten by Rust trusted clock.
        "flow_mode": flow_mode,
        "expected_audience_checkout": expected_audience_checkout,
        "expected_nonce_checkout": expected_nonce_checkout,
        "expected_audience_payment": expected_audience_payment,
        "expected_nonce_payment": expected_nonce_payment,
        "trusted_keys": trusted_keys,
        "artifacts": {
            "checkout_mandate_token": checkout_mandate_token,
            "payment_mandate_token": payment_mandate_token,
            "checkout_jwt": resolved_checkout_jwt,
            "receipt_jwt": None,
            "is_payment_receipt": True,
        },
    }
    if mandate_usage_context is not None:
        ap2_bundle["mandate_usage_context"] = mandate_usage_context

    # Always convert credentials to an opaque SHA-256 ref (never raw PAN/token/cryptogram).
    cred_ref = sanitize_credential_reference(raw_payment_credential)

    req_body: dict[str, Any] = {
        "tx_id": resolved_tx_id,
        "idempotency_key": resolved_idem,
        "mission_id": mission_id,
        "expected_mission_version": int(mission_version),
        "merchant_id": routing["merchant_id"],
        "checkout_domain": routing["checkout_domain"],
        "payee_id": routing["payee_id"],
        "currency": routing["currency"],
        "expected_total_minor": routing["expected_total_minor"],
        "line_items": routing["line_items"],
        "price_breakdown": routing["price_breakdown"],
        "checkout_hash": checkout_hash,
        "ap2_bundle": ap2_bundle,
        "ap2_correlation": {
            "ap2_context_id": (ap2_context_id or "")[:256],
            "ap2_task_id": (ap2_task_id or "")[:256],
            "payment_credential_ref": cred_ref,
            "flow_mode": flow_mode,
        },
        "resume_pending": bool(resume_pending),
        "auto_capture": bool(auto_capture),
    }
    if approval_token:
        req_body["approval_token"] = approval_token

    try:
        pg_resp = client.execute_ap2_payment(req_body)
    except PayguardGatewayError as exc:
        err_receipt, err_jwt, err_signed = _build_error_receipt(
            payment_mandate_token=payment_mandate_token,
            tx_id=resolved_tx_id,
            error_code="PAYGUARD_GATEWAY_ERROR",
            error_description=str(exc),
            issuer=receipt_issuer,
            mpp_signing_key_path=mpp_signing_key_path,
        )
        return BridgeResult(
            decision="BLOCK",
            state="BLOCKED",
            tx_id=resolved_tx_id,
            provider_executed=False,
            reason_codes=[str(exc.body.get("error_code") or "PAYGUARD_GATEWAY_ERROR")],
            payment_receipt=err_receipt,
            payment_receipt_jwt=err_jwt,
            receipt_signed=err_signed,
            error_message=str(exc),
        )

    decision = str(pg_resp.get("decision") or "BLOCK")
    state = str(pg_resp.get("state") or "BLOCKED")
    attempt_id = str(pg_resp.get("attempt_id") or "")
    reason_codes = list(pg_resp.get("reason_codes") or [])
    ap2_verified = pg_resp.get("ap2_verified")
    permit = pg_resp.get("permit") or {}
    permit_id = str(permit.get("permit_id") or "")
    provider_executed = bool(pg_resp.get("provider_executed"))
    is_replay = bool(pg_resp.get("is_idempotent_replay"))

    if decision == "ALLOW" and state in ("SUCCEEDED", "PROVIDER_AUTHORIZED"):
        receipt, receipt_jwt, receipt_signed = _build_receipt_from_allow(
            pg_resp=pg_resp,
            payment_mandate_token=payment_mandate_token,
            issuer=receipt_issuer,
            mpp_signing_key_path=mpp_signing_key_path,
        )
        if attempt_id:
            with contextlib.suppress(PayguardGatewayError):
                _record_receipt_best_effort(
                    client, resolved_tx_id, receipt, receipt_jwt, receipt_signed
                )
        return BridgeResult(
            decision="ALLOW",
            state=state,
            tx_id=resolved_tx_id,
            attempt_id=attempt_id,
            permit_id=permit_id,
            provider_ref=str(pg_resp.get("provider_ref") or ""),
            capture_ref=str(pg_resp.get("capture_ref") or ""),
            provider_executed=provider_executed,
            ap2_verified=ap2_verified,
            reason_codes=reason_codes,
            payment_receipt=receipt,
            payment_receipt_jwt=receipt_jwt,
            receipt_signed=receipt_signed,
            is_idempotent_replay=is_replay,
        )

    if decision == "ASK_USER":
        approval_path = str(pg_resp.get("approval_path") or f"/decisions/{resolved_tx_id}")
        return BridgeResult(
            decision="ASK_USER",
            state=state,
            tx_id=resolved_tx_id,
            attempt_id=attempt_id,
            provider_executed=False,
            ap2_verified=ap2_verified,
            reason_codes=reason_codes,
            approval_url=f"{frontend_url}{approval_path}",
            is_idempotent_replay=is_replay,
        )

    # BLOCK, CANCELLED, DECLINED, or failed-to-dispatch: never fabricate a Success receipt.
    err_code = reason_codes[0] if reason_codes else f"PAYGUARD_{decision}"
    err_desc = (
        f"PAYGUARD did not authorize/complete payment (decision={decision}, state={state}, "
        f"reasons={','.join(reason_codes)})"
    )
    err_receipt, err_jwt, err_signed = _build_error_receipt(
        payment_mandate_token=payment_mandate_token,
        tx_id=resolved_tx_id,
        error_code=err_code,
        error_description=err_desc,
        issuer=receipt_issuer,
        mpp_signing_key_path=mpp_signing_key_path,
    )
    if attempt_id:
        with contextlib.suppress(PayguardGatewayError):
            _record_receipt_best_effort(client, resolved_tx_id, err_receipt, err_jwt, err_signed)
    return BridgeResult(
        decision="BLOCK" if decision != "ALLOW" else "ERROR",
        state=state,
        tx_id=resolved_tx_id,
        attempt_id=attempt_id,
        permit_id=permit_id,
        provider_executed=provider_executed,
        ap2_verified=ap2_verified,
        reason_codes=reason_codes,
        payment_receipt=err_receipt,
        payment_receipt_jwt=err_jwt,
        receipt_signed=err_signed,
        is_idempotent_replay=is_replay,
        error_message=err_desc,
    )


def build_base64url_sha256(value: str) -> str:
    """Thin re-export for test helpers."""
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).rstrip(b"=").decode()
