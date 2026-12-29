"""Fail-closed AP2 verification engine wrapping the official ``ap2.sdk``."""

from __future__ import annotations

import json
from typing import Any

from ap2.sdk.checkout_mandate_chain import CheckoutMandateChain
from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_payment_mandate import AmountRange, PaymentReference
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.checkout import Checkout
from ap2.sdk.jwt_helper import verify_jwt
from ap2.sdk.mandate import MandateClient, SdJwtMandate
from ap2.sdk.payment_mandate_chain import PaymentMandateChain
from ap2.sdk.receipt_wrapper import ReceiptClient
from ap2.sdk.sdjwt import common as sdjwt_common
from ap2.sdk.utils import b64url_decode, compute_sha256_b64url
from jwcrypto.jwk import JWK
from pydantic import ValidationError

from payguard_ap2.contracts import (
    CONTRACT_VERSION,
    Ap2VerificationRequest,
    Ap2VerificationResponse,
    VerifiedAp2Evidence,
    VerifiedLineItem,
    VerifiedTotalEntry,
)
from payguard_ap2.fixtures import canonical_ec_jwk_fingerprint

_SUPPORTED_CHECKOUT_OPEN_VCT = "mandate.checkout.open.1"
_SUPPORTED_CHECKOUT_CLOSED_VCT = "mandate.checkout.1"
_SUPPORTED_PAYMENT_OPEN_VCT = "mandate.payment.open.1"
_SUPPORTED_PAYMENT_CLOSED_VCT = "mandate.payment.1"
_SUPPORTED_VCTS = frozenset(
    {
        _SUPPORTED_CHECKOUT_OPEN_VCT,
        _SUPPORTED_CHECKOUT_CLOSED_VCT,
        _SUPPORTED_PAYMENT_OPEN_VCT,
        _SUPPORTED_PAYMENT_CLOSED_VCT,
    }
)
_COMPACT_JWT_PARTS = 3


def _fail(
    request: Ap2VerificationRequest,
    error_codes: list[str],
    detail: str,
) -> Ap2VerificationResponse:
    return Ap2VerificationResponse(
        contract_version=CONTRACT_VERSION,
        request_id=request.request_id,
        tx_id=request.tx_id,
        verified=False,
        error_codes=error_codes,
        error_detail=detail,
        extracted_evidence=None,
    )


def _load_public_jwk(jwk_dict: dict[str, Any], label: str) -> JWK:
    if "d" in jwk_dict:
        raise ValueError(f"{label} must be a public JWK without private scalar 'd'")
    if jwk_dict.get("kty") != "EC" or jwk_dict.get("crv") != "P-256":
        raise ValueError(f"{label} must use EC P-256")
    return JWK(**jwk_dict)


def _canonical_chain_segment(segment: str, index: int, total: int) -> str:
    """Restore trailing ``~`` stripped when joining dSD-JWT segments."""
    if index == total - 1 or segment.endswith("~"):
        return segment
    if "~" not in segment:
        return segment + "~"
    last_segment = segment.rsplit("~", maxsplit=1)[-1]
    if len(last_segment.split(".")) == _COMPACT_JWT_PARTS:
        return segment
    return segment + "~"


def _scan_unsupported_vcts(token: str) -> list[str]:
    """Pre-scan raw SD-JWT payload/disclosures for unsupported ``vct`` versions."""
    bad_vcts: list[str] = []
    for segment in token.split("~~"):
        parts = segment.split("~")
        if not parts:
            continue
        issuer_jwt_parts = parts[0].split(".")
        if len(issuer_jwt_parts) == _COMPACT_JWT_PARTS:
            try:
                payload = json.loads(b64url_decode(issuer_jwt_parts[1]).decode("utf-8"))
                if isinstance(payload, dict):
                    vct = payload.get("vct")
                    if isinstance(vct, str) and vct not in _SUPPORTED_VCTS:
                        bad_vcts.append(vct)
            except Exception:
                pass
        for disc in parts[1:]:
            if not disc or "." in disc:
                continue
            try:
                arr = json.loads(b64url_decode(disc).decode("utf-8"))
                if isinstance(arr, list) and len(arr) >= 2 and isinstance(arr[-1], dict):
                    vct = arr[-1].get("vct")
                    if isinstance(vct, str) and vct not in _SUPPORTED_VCTS:
                        bad_vcts.append(vct)
            except Exception:
                continue
    return bad_vcts


def _classify_verify_exception(exc: Exception) -> str:
    msg = str(exc).lower()
    if "expired at" in msg or "iat is in the future" in msg:
        return "MANDATE_EXPIRED"
    if isinstance(exc, ValidationError):
        return "INVALID_MANDATE_STRUCTURE"
    if (
        "signature" in msg
        or "verification failed" in msg
        or "invalidjws" in type(exc).__name__.lower()
        or "invalidsignature" in type(exc).__name__.lower()
    ):
        return "INVALID_SIGNATURE"
    if "sd_hash mismatch" in msg or "issuer_jwt_hash mismatch" in msg:
        return "TAMPERED_SIGNED_CONTENT"
    if "aud mismatch" in msg or "nonce mismatch" in msg or "missing required 'iat'" in msg:
        return "KEY_BINDING_MISMATCH"
    if "malformed" in msg or "invalid" in msg or "unexpected jwt typ" in msg:
        return "INVALID_MANDATE_STRUCTURE"
    return "AP2_VERIFICATION_FAILED"


def _extract_time_bounds(
    tokens: list[str],
    payload_dicts: list[dict[str, Any]],
) -> tuple[int | None, int | None]:
    exps: list[int] = []
    iats: list[int] = []
    for p in payload_dicts:
        exp = p.get("exp")
        if isinstance(exp, int) and not isinstance(exp, bool):
            exps.append(exp)
        iat = p.get("iat")
        if isinstance(iat, int) and not isinstance(iat, bool):
            iats.append(iat)
    for token in tokens:
        segments = token.split("~~")
        for idx, seg in enumerate(segments):
            canon = _canonical_chain_segment(seg, idx, len(segments))
            try:
                parsed = sdjwt_common.parse_token(canon)
                outer_iat = parsed.payload.get("iat")
                if isinstance(outer_iat, int) and not isinstance(outer_iat, bool):
                    iats.append(outer_iat)
                outer_exp = parsed.payload.get("exp")
                if isinstance(outer_exp, int) and not isinstance(outer_exp, bool):
                    exps.append(outer_exp)
            except ValueError:
                continue
    return (min(exps) if exps else None, max(iats) if iats else None)


def _validate_checkout_object(checkout: Checkout) -> tuple[int, int, list[str]]:
    errors: list[str] = []
    if checkout.merchant is None:
        errors.append("Checkout object missing required merchant field")
    if not checkout.line_items:
        errors.append("Checkout object must contain at least one line item")

    subtotals = [t for t in checkout.totals if t.type == "subtotal"]
    totals = [t for t in checkout.totals if t.type == "total"]
    if len(subtotals) != 1 or len(totals) != 1:
        errors.append("Checkout totals must contain exactly one subtotal and one total entry")
        return 0, 0, errors

    subtotal_minor = subtotals[0].amount
    total_minor = totals[0].amount
    if subtotal_minor < 0 or total_minor < 0:
        errors.append("Checkout subtotal and total amounts must be non-negative")

    computed_subtotal = 0
    for li in checkout.line_items:
        if li.quantity < 1 or li.item.price < 0:
            errors.append(f"Invalid line item pricing/quantity for {li.id}")
            continue
        computed_subtotal += li.item.price * li.quantity

    if computed_subtotal != subtotal_minor:
        errors.append(
            f"Checkout line-items subtotal mismatch: computed {computed_subtotal}, "
            f"declared {subtotal_minor}"
        )

    other_sum = 0
    for entry in checkout.totals:
        if entry.type in ("tax", "fulfillment", "fee") and entry.amount < 0:
            errors.append(f"Checkout total entry '{entry.type}' must be non-negative")
        if entry.type != "total":
            other_sum += entry.amount
    if other_sum != total_minor:
        errors.append(
            f"Checkout totals breakdown mismatch: computed {other_sum}, declared {total_minor}"
        )

    return subtotal_minor, total_minor, errors


def verify_ap2_request(request: Ap2VerificationRequest) -> Ap2VerificationResponse:
    """Independently verify official AP2 mandates, checkout JWT, bindings, and receipt.

    Always fails closed: never raises uncaught exceptions and never sets
    ``verified=True`` unless every mandatory check passes.
    """
    try:
        return _verify_ap2_request_inner(request)
    except Exception as exc:  # pragma: no cover - final fail-closed guard
        return _fail(
            request,
            [_classify_verify_exception(exc)],
            f"Fail-closed exception during AP2 verification: {exc}",
        )


def _verify_ap2_request_inner(request: Ap2VerificationRequest) -> Ap2VerificationResponse:
    if request.contract_version != CONTRACT_VERSION:
        return _fail(
            request,
            ["UNSUPPORTED_CONTRACT_VERSION"],
            f"Expected contract_version '{CONTRACT_VERSION}', got '{request.contract_version}'",
        )

    # Pre-scan for unsupported mandate versions before Pydantic literal checks.
    bad_vcts = _scan_unsupported_vcts(request.artifacts.checkout_mandate_token) + (
        _scan_unsupported_vcts(request.artifacts.payment_mandate_token)
    )
    if bad_vcts:
        return _fail(
            request,
            ["UNSUPPORTED_MANDATE_VERSION"],
            f"Unsupported mandate vct version(s): {sorted(set(bad_vcts))}",
        )

    # Validate trusted public JWKs (never accept private key material).
    try:
        user_jwk = _load_public_jwk(
            request.trusted_keys.user_issuer_public_jwk, "user_issuer_public_jwk"
        )
    except Exception as exc:
        return _fail(request, ["INVALID_TRUSTED_KEY"], str(exc))

    if request.trusted_keys.merchant_public_jwk is None:
        return _fail(
            request,
            ["MERCHANT_KEY_MISSING"],
            "merchant_public_jwk is required to verify merchant-signed checkout_jwt",
        )
    try:
        merchant_jwk = _load_public_jwk(
            request.trusted_keys.merchant_public_jwk, "merchant_public_jwk"
        )
    except Exception as exc:
        return _fail(request, ["INVALID_TRUSTED_KEY"], str(exc))

    # Quirk 1: CheckoutMandateChain does NOT verify checkout_jwt signature.
    # Verify merchant ES256 signature FIRST before trusting any Checkout claim.
    try:
        checkout_payload = verify_jwt(request.artifacts.checkout_jwt, merchant_jwk)
    except Exception as exc:
        return _fail(
            request,
            ["INVALID_SIGNATURE"],
            f"Merchant checkout_jwt signature verification failed: {exc}",
        )

    try:
        checkout = Checkout.model_validate(checkout_payload)
    except ValidationError as exc:
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            f"checkout_jwt payload failed official AP2 Checkout schema validation: {exc}",
        )

    subtotal_minor, total_minor, checkout_errors = _validate_checkout_object(checkout)
    if checkout_errors or checkout.merchant is None:
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            "; ".join(checkout_errors),
        )

    computed_checkout_hash = compute_sha256_b64url(request.artifacts.checkout_jwt)
    client = MandateClient()

    if request.flow_mode == "DIRECT":
        return _verify_direct(
            request=request,
            client=client,
            user_jwk=user_jwk,
            checkout=checkout,
            subtotal_minor=subtotal_minor,
            total_minor=total_minor,
            computed_checkout_hash=computed_checkout_hash,
        )

    return _verify_autonomous(
        request=request,
        client=client,
        user_jwk=user_jwk,
        checkout=checkout,
        subtotal_minor=subtotal_minor,
        total_minor=total_minor,
        computed_checkout_hash=computed_checkout_hash,
    )


def _verify_direct(
    *,
    request: Ap2VerificationRequest,
    client: MandateClient,
    user_jwk: JWK,
    checkout: Checkout,
    subtotal_minor: int,
    total_minor: int,
    computed_checkout_hash: str,
) -> Ap2VerificationResponse:
    checkout_tok = request.artifacts.checkout_mandate_token
    payment_tok = request.artifacts.payment_mandate_token
    if "~~" in checkout_tok or "~~" in payment_tok:
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            "DIRECT flow expects single user-signed mandates, not delegation chains",
        )

    # Quirk 4: single-token verification requires JWK instance + payload_type.
    try:
        verified_checkout = client.verify(
            token=checkout_tok,
            key_or_provider=user_jwk,
            payload_type=CheckoutMandate,
            clock_skew_seconds=0,
            current_time=request.evaluation_unix_ts,
        )
    except Exception as exc:
        return _fail(
            request,
            [_classify_verify_exception(exc)],
            f"Direct CheckoutMandate verification failed: {exc}",
        )

    try:
        verified_payment = client.verify(
            token=payment_tok,
            key_or_provider=user_jwk,
            payload_type=PaymentMandate,
            clock_skew_seconds=0,
            current_time=request.evaluation_unix_ts,
        )
    except Exception as exc:
        return _fail(
            request,
            [_classify_verify_exception(exc)],
            f"Direct PaymentMandate verification failed: {exc}",
        )

    if not isinstance(verified_checkout, SdJwtMandate) or not isinstance(
        verified_payment, SdJwtMandate
    ):
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            "Expected SdJwtMandate results for DIRECT flow",
        )

    closed_checkout: CheckoutMandate = verified_checkout.mandate_payload
    closed_payment: PaymentMandate = verified_payment.mandate_payload

    errors = _verify_cross_mandate_bindings(
        request=request,
        closed_checkout=closed_checkout,
        closed_payment=closed_payment,
        checkout=checkout,
        total_minor=total_minor,
        computed_checkout_hash=computed_checkout_hash,
    )
    if errors:
        return _fail(request, [e[0] for e in errors], "; ".join(e[1] for e in errors))

    receipt_verified, receipt_reference, receipt_err = _verify_optional_receipt(
        request=request,
        client=client,
    )
    if receipt_err is not None:
        return _fail(request, [receipt_err[0]], receipt_err[1])

    min_exp, max_iat = _extract_time_bounds(
        [checkout_tok, payment_tok],
        [closed_checkout.model_dump(), closed_payment.model_dump()],
    )
    closed_leaf = client.get_closed_mandate_jwt(payment_tok)
    evidence = _build_evidence(
        flow_mode="DIRECT",
        open_checkout_vct=None,
        closed_checkout=closed_checkout,
        open_payment_vct=None,
        closed_payment=closed_payment,
        checkout=checkout,
        subtotal_minor=subtotal_minor,
        total_minor=total_minor,
        computed_checkout_hash=computed_checkout_hash,
        open_checkout_sd_hash=None,
        open_payment_conditional_tx_id=None,
        bound_agent_jwk_thumbprint=None,
        open_payment_max_amount_minor=None,
        open_payment_currency=None,
        min_exp_unix_ts=min_exp,
        max_iat_unix_ts=max_iat,
        closed_payment_leaf_hash=compute_sha256_b64url(closed_leaf),
        receipt_verified=receipt_verified,
        receipt_reference=receipt_reference,
    )
    return Ap2VerificationResponse(
        contract_version=CONTRACT_VERSION,
        request_id=request.request_id,
        tx_id=request.tx_id,
        verified=True,
        error_codes=[],
        error_detail=None,
        extracted_evidence=evidence,
    )


def _verify_autonomous(
    *,
    request: Ap2VerificationRequest,
    client: MandateClient,
    user_jwk: JWK,
    checkout: Checkout,
    subtotal_minor: int,
    total_minor: int,
    computed_checkout_hash: str,
) -> Ap2VerificationResponse:
    checkout_chain_tok = request.artifacts.checkout_mandate_token
    payment_chain_tok = request.artifacts.payment_mandate_token

    if "~~" not in checkout_chain_tok or "~~" not in payment_chain_tok:
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            "AUTONOMOUS flow requires open~~closed delegation chains for checkout and payment",
        )
    if request.trusted_keys.expected_agent_public_jwk is None:
        return _fail(
            request,
            ["KEY_BINDING_MISMATCH"],
            "expected_agent_public_jwk is required for AUTONOMOUS flow verification",
        )
    try:
        expected_agent_fp = canonical_ec_jwk_fingerprint(
            request.trusted_keys.expected_agent_public_jwk
        )
    except ValueError as exc:
        return _fail(request, ["INVALID_TRUSTED_KEY"], str(exc))

    if not (
        request.expected_audience_checkout
        and request.expected_nonce_checkout
        and request.expected_audience_payment
        and request.expected_nonce_payment
    ):
        return _fail(
            request,
            ["KEY_BINDING_MISMATCH"],
            "expected_audience and expected_nonce are mandatory for AUTONOMOUS KB-SD-JWT chains",
        )

    # Quirk 3 & 4: pass callable key provider, explicit expected_aud/nonce, clock_skew=0.
    try:
        checkout_payloads = client.verify(
            token=checkout_chain_tok,
            key_or_provider=lambda _tok: user_jwk,
            expected_aud=request.expected_audience_checkout,
            expected_nonce=request.expected_nonce_checkout,
            clock_skew_seconds=0,
            current_time=request.evaluation_unix_ts,
        )
    except Exception as exc:
        return _fail(
            request,
            [_classify_verify_exception(exc)],
            f"Autonomous CheckoutMandate chain verification failed: {exc}",
        )

    try:
        payment_payloads = client.verify(
            token=payment_chain_tok,
            key_or_provider=lambda _tok: user_jwk,
            expected_aud=request.expected_audience_payment,
            expected_nonce=request.expected_nonce_payment,
            clock_skew_seconds=0,
            current_time=request.evaluation_unix_ts,
        )
    except Exception as exc:
        return _fail(
            request,
            [_classify_verify_exception(exc)],
            f"Autonomous PaymentMandate chain verification failed: {exc}",
        )

    if not isinstance(checkout_payloads, list) or not isinstance(payment_payloads, list):
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            "Expected payload lists from chain verification",
        )

    try:
        checkout_chain = CheckoutMandateChain.parse(checkout_payloads)
        payment_chain = PaymentMandateChain.parse(payment_payloads)
    except (ValidationError, ValueError) as exc:
        return _fail(
            request,
            ["INVALID_MANDATE_STRUCTURE"],
            f"Failed to parse AP2 mandate chains: {exc}",
        )

    # Verify agent key binding in BOTH open mandates against Rust's registered agent JWK.
    for label, open_cnf in (
        ("OpenCheckoutMandate", checkout_chain.open_mandate.cnf),
        ("OpenPaymentMandate", payment_chain.open_mandate.cnf),
    ):
        cnf_jwk = open_cnf.get("jwk") if isinstance(open_cnf, dict) else None
        if not isinstance(cnf_jwk, dict):
            return _fail(
                request,
                ["KEY_BINDING_MISMATCH"],
                f"{label} missing cnf.jwk confirmation key",
            )
        try:
            actual_fp = canonical_ec_jwk_fingerprint(cnf_jwk)
        except ValueError as exc:
            return _fail(request, ["KEY_BINDING_MISMATCH"], f"{label} invalid cnf.jwk: {exc}")
        if actual_fp != expected_agent_fp:
            return _fail(
                request,
                ["KEY_BINDING_MISMATCH"],
                f"{label} cnf.jwk fingerprint does not match expected agent key",
            )

    errors = _verify_cross_mandate_bindings(
        request=request,
        closed_checkout=checkout_chain.closed_mandate,
        closed_payment=payment_chain.closed_mandate,
        checkout=checkout,
        total_minor=total_minor,
        computed_checkout_hash=computed_checkout_hash,
    )
    if errors:
        return _fail(request, [e[0] for e in errors], "; ".join(e[1] for e in errors))

    # Official CheckoutMandateChain constraint evaluation (merchants, line items, checkout hash).
    chk_violations = checkout_chain.verify(
        expected_checkout_hash=computed_checkout_hash,
        checkout_jwt=request.artifacts.checkout_jwt,
    )
    if chk_violations:
        code = (
            "CHECKOUT_HASH_MISMATCH"
            if any("checkout_hash mismatch" in v for v in chk_violations)
            else "CONSTRAINT_VIOLATION"
        )
        return _fail(request, [code], "; ".join(chk_violations))

    # Compute exact open_checkout_sd_hash over segment 0 of the checkout delegation chain.
    chk_segments = checkout_chain_tok.split("~~")
    open_chk_canon = _canonical_chain_segment(chk_segments[0], 0, len(chk_segments))
    open_checkout_sd_hash = sdjwt_common.compute_sd_hash(sdjwt_common.parse_token(open_chk_canon))

    # Require explicit PaymentReference linkage in OpenPaymentMandate.
    pay_refs = [
        c for c in payment_chain.open_mandate.constraints if isinstance(c, PaymentReference)
    ]
    if len(pay_refs) != 1:
        return _fail(
            request,
            ["MANDATE_LINKAGE_MISMATCH"],
            "OpenPaymentMandate must contain exactly one payment.reference constraint",
        )
    open_payment_conditional_tx_id = pay_refs[0].conditional_transaction_id

    # Official PaymentMandateChain constraint evaluation (amount, payee, linkage, tx_id).
    pay_violations = payment_chain.verify(
        expected_transaction_id=computed_checkout_hash,
        expected_open_checkout_hash=open_checkout_sd_hash,
    )
    if pay_violations:
        if any(
            "PaymentReference mismatch" in v or "transaction_id mismatch" in v
            for v in pay_violations
        ):
            code = "MANDATE_LINKAGE_MISMATCH"
        else:
            code = "CONSTRAINT_VIOLATION"
        return _fail(request, [code], "; ".join(pay_violations))

    open_amount_max: int | None = None
    open_amount_currency: str | None = None
    for constraint in payment_chain.open_mandate.constraints:
        if isinstance(constraint, AmountRange):
            open_amount_max = constraint.max
            open_amount_currency = constraint.currency

    receipt_verified, receipt_reference, receipt_err = _verify_optional_receipt(
        request=request,
        client=client,
    )
    if receipt_err is not None:
        return _fail(request, [receipt_err[0]], receipt_err[1])

    min_exp, max_iat = _extract_time_bounds(
        [checkout_chain_tok, payment_chain_tok],
        checkout_payloads + payment_payloads,
    )
    closed_leaf = client.get_closed_mandate_jwt(payment_chain_tok)
    evidence = _build_evidence(
        flow_mode="AUTONOMOUS",
        open_checkout_vct=checkout_chain.open_mandate.vct,
        closed_checkout=checkout_chain.closed_mandate,
        open_payment_vct=payment_chain.open_mandate.vct,
        closed_payment=payment_chain.closed_mandate,
        checkout=checkout,
        subtotal_minor=subtotal_minor,
        total_minor=total_minor,
        computed_checkout_hash=computed_checkout_hash,
        open_checkout_sd_hash=open_checkout_sd_hash,
        open_payment_conditional_tx_id=open_payment_conditional_tx_id,
        bound_agent_jwk_thumbprint=expected_agent_fp,
        open_payment_max_amount_minor=open_amount_max,
        open_payment_currency=open_amount_currency,
        min_exp_unix_ts=min_exp,
        max_iat_unix_ts=max_iat,
        closed_payment_leaf_hash=compute_sha256_b64url(closed_leaf),
        receipt_verified=receipt_verified,
        receipt_reference=receipt_reference,
    )
    return Ap2VerificationResponse(
        contract_version=CONTRACT_VERSION,
        request_id=request.request_id,
        tx_id=request.tx_id,
        verified=True,
        error_codes=[],
        error_detail=None,
        extracted_evidence=evidence,
    )


def _verify_cross_mandate_bindings(
    *,
    request: Ap2VerificationRequest,
    closed_checkout: CheckoutMandate,
    closed_payment: PaymentMandate,
    checkout: Checkout,
    total_minor: int,
    computed_checkout_hash: str,
) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    if closed_checkout.checkout_jwt != request.artifacts.checkout_jwt:
        errors.append(
            (
                "TAMPERED_SIGNED_CONTENT",
                "Closed CheckoutMandate checkout_jwt does not match presented checkout_jwt",
            )
        )
    if closed_checkout.checkout_hash != computed_checkout_hash:
        errors.append(
            (
                "CHECKOUT_HASH_MISMATCH",
                "Closed CheckoutMandate checkout_hash mismatch: "
                f"expected {computed_checkout_hash}, got {closed_checkout.checkout_hash}",
            )
        )
    if closed_payment.transaction_id != computed_checkout_hash:
        errors.append(
            (
                "MANDATE_LINKAGE_MISMATCH",
                f"PaymentMandate transaction_id mismatch: expected {computed_checkout_hash}, "
                f"got {closed_payment.transaction_id}",
            )
        )
    if closed_payment.payment_amount.currency != checkout.currency:
        errors.append(
            (
                "MANDATE_CURRENCY_MISMATCH",
                f"Payment currency {closed_payment.payment_amount.currency} does not match "
                f"checkout currency {checkout.currency}",
            )
        )
    if closed_payment.payment_amount.amount != total_minor:
        errors.append(
            (
                "MANDATE_AMOUNT_MISMATCH",
                f"Payment amount {closed_payment.payment_amount.amount} does not match "
                f"checkout total {total_minor}",
            )
        )
    return errors


def _verify_optional_receipt(
    *,
    request: Ap2VerificationRequest,
    client: MandateClient,
) -> tuple[bool | None, str | None, tuple[str, str] | None]:
    receipt_jwt = request.artifacts.receipt_jwt
    if receipt_jwt is None:
        return None, None, None

    if request.trusted_keys.receipt_issuer_public_jwk is None:
        return (
            None,
            None,
            (
                "INVALID_TRUSTED_KEY",
                "receipt_issuer_public_jwk is required when receipt_jwt is provided",
            ),
        )
    try:
        receipt_jwk = _load_public_jwk(
            request.trusted_keys.receipt_issuer_public_jwk,
            "receipt_issuer_public_jwk",
        )
    except Exception as exc:
        return None, None, ("INVALID_TRUSTED_KEY", str(exc))

    target_token = (
        request.artifacts.payment_mandate_token
        if request.artifacts.is_payment_receipt
        else request.artifacts.checkout_mandate_token
    )
    expected_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(target_token))

    # Quirk 5: ReceiptClient.verify_receipt requires a JWK and a non-None callback.
    res = ReceiptClient().verify_receipt(
        receipt_jwt=receipt_jwt,
        receipt_issuer_public_key=receipt_jwk,  # type: ignore[arg-type]
        has_reference_in_store_cb=lambda ref: ref == expected_ref,
        is_payment_receipt=request.artifacts.is_payment_receipt,
    )
    if res.get("verified") is True:
        return True, expected_ref, None
    err = res.get("error")
    msg = str(res.get("message", "Receipt verification failed"))
    if err == "receipt_reference_not_found_in_store":
        return False, None, ("INVALID_RECEIPT_REFERENCE", msg)
    return False, None, ("INVALID_SIGNATURE", msg)


def _build_evidence(
    *,
    flow_mode: str,
    open_checkout_vct: str | None,
    closed_checkout: CheckoutMandate,
    open_payment_vct: str | None,
    closed_payment: PaymentMandate,
    checkout: Checkout,
    subtotal_minor: int,
    total_minor: int,
    computed_checkout_hash: str,
    open_checkout_sd_hash: str | None,
    open_payment_conditional_tx_id: str | None,
    bound_agent_jwk_thumbprint: str | None,
    open_payment_max_amount_minor: int | None,
    open_payment_currency: str | None,
    min_exp_unix_ts: int | None,
    max_iat_unix_ts: int | None,
    closed_payment_leaf_hash: str,
    receipt_verified: bool | None,
    receipt_reference: str | None,
) -> VerifiedAp2Evidence:
    assert checkout.merchant is not None
    return VerifiedAp2Evidence(
        flow_mode=flow_mode,  # type: ignore[arg-type]
        checkout_mandate_vct=closed_checkout.vct,
        open_checkout_mandate_vct=open_checkout_vct,
        payment_mandate_vct=closed_payment.vct,
        open_payment_mandate_vct=open_payment_vct,
        checkout_id=checkout.id,
        computed_checkout_hash=computed_checkout_hash,
        closed_checkout_hash=closed_checkout.checkout_hash,
        payment_transaction_id=closed_payment.transaction_id,
        open_checkout_sd_hash=open_checkout_sd_hash,
        open_payment_conditional_tx_id=open_payment_conditional_tx_id,
        bound_agent_jwk_thumbprint=bound_agent_jwk_thumbprint,
        checkout_merchant_id=checkout.merchant.id,
        checkout_merchant_name=checkout.merchant.name,
        checkout_merchant_website=checkout.merchant.website,
        payment_payee_id=closed_payment.payee.id,
        payment_payee_name=closed_payment.payee.name,
        payment_payee_website=closed_payment.payee.website,
        checkout_currency=checkout.currency,
        payment_currency=closed_payment.payment_amount.currency,
        checkout_subtotal_minor=subtotal_minor,
        checkout_total_minor=total_minor,
        checkout_totals=[
            VerifiedTotalEntry(
                type=t.type,
                amount_minor=t.amount,
                display_text=t.display_text,
            )
            for t in checkout.totals
        ],
        checkout_line_items=[
            VerifiedLineItem(
                id=li.id,
                sku=li.item.id,
                title=li.item.title,
                quantity=li.quantity,
                unit_price_minor=li.item.price,
            )
            for li in checkout.line_items
        ],
        payment_amount_minor=closed_payment.payment_amount.amount,
        open_payment_max_amount_minor=open_payment_max_amount_minor,
        open_payment_currency=open_payment_currency,
        min_exp_unix_ts=min_exp_unix_ts,
        max_iat_unix_ts=max_iat_unix_ts,
        closed_payment_leaf_hash=closed_payment_leaf_hash,
        receipt_verified=receipt_verified,
        receipt_reference=receipt_reference,
    )
