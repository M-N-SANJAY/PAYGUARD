"""Versioned strict JSON contract for the Rust <-> Python AP2 boundary.

Phase 1 uses local stdin/stdout JSON messages under contract version
``payguard.ap2.v1``. All models forbid unknown fields and enforce strict types.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "payguard.ap2.v1"

FlowMode = Literal["DIRECT", "AUTONOMOUS"]


class StrictContractModel(BaseModel):
    """Base model forbidding extra fields and enforcing strict validation."""

    model_config = ConfigDict(extra="forbid", strict=True)


class TrustedKeysPayload(StrictContractModel):
    """Public JWKs supplied by Rust's trusted registries (never private keys)."""

    user_issuer_public_jwk: dict[str, Any]
    expected_agent_public_jwk: dict[str, Any] | None = None
    merchant_public_jwk: dict[str, Any] | None = None
    receipt_issuer_public_jwk: dict[str, Any] | None = None


class Ap2ArtifactsPayload(StrictContractModel):
    """Raw signed AP2 artifacts presented for deterministic verification."""

    checkout_mandate_token: str = Field(min_length=1)
    payment_mandate_token: str = Field(min_length=1)
    checkout_jwt: str = Field(min_length=1)
    receipt_jwt: str | None = None
    is_payment_receipt: bool = True


class Ap2VerificationRequest(StrictContractModel):
    """Request sent from Rust authorization core to Python AP2 adapter."""

    contract_version: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    tx_id: str = Field(min_length=1)
    evaluation_unix_ts: int
    flow_mode: FlowMode
    expected_audience_checkout: str | None = None
    expected_nonce_checkout: str | None = None
    expected_audience_payment: str | None = None
    expected_nonce_payment: str | None = None
    trusted_keys: TrustedKeysPayload
    artifacts: Ap2ArtifactsPayload


class VerifiedLineItem(StrictContractModel):
    """Line item extracted from a verified merchant-signed Checkout JWT."""

    id: str
    sku: str
    title: str
    quantity: int = Field(ge=1)
    unit_price_minor: int = Field(ge=0)


class VerifiedTotalEntry(StrictContractModel):
    """Pricing breakdown entry extracted from a verified Checkout JWT."""

    type: str
    amount_minor: int
    display_text: str | None = None


class VerifiedAp2Evidence(StrictContractModel):
    """Cryptographically verified AP2 claims returned to Rust for policy checks."""

    flow_mode: FlowMode
    checkout_mandate_vct: str
    open_checkout_mandate_vct: str | None = None
    payment_mandate_vct: str
    open_payment_mandate_vct: str | None = None
    checkout_id: str
    computed_checkout_hash: str
    closed_checkout_hash: str
    payment_transaction_id: str
    open_checkout_sd_hash: str | None = None
    open_payment_conditional_tx_id: str | None = None
    bound_agent_jwk_thumbprint: str | None = None
    checkout_merchant_id: str
    checkout_merchant_name: str
    checkout_merchant_website: str | None = None
    payment_payee_id: str
    payment_payee_name: str
    payment_payee_website: str | None = None
    checkout_currency: str
    payment_currency: str
    checkout_subtotal_minor: int = Field(ge=0)
    checkout_total_minor: int = Field(ge=0)
    checkout_totals: list[VerifiedTotalEntry]
    checkout_line_items: list[VerifiedLineItem]
    payment_amount_minor: int = Field(ge=0)
    open_payment_max_amount_minor: int | None = None
    open_payment_currency: str | None = None
    min_exp_unix_ts: int | None = None
    max_iat_unix_ts: int | None = None
    closed_payment_leaf_hash: str
    receipt_verified: bool | None = None
    receipt_reference: str | None = None


class Ap2VerificationResponse(StrictContractModel):
    """Response returned from Python AP2 adapter to Rust authorization core."""

    contract_version: str = CONTRACT_VERSION
    request_id: str
    tx_id: str
    verified: bool
    error_codes: list[str]
    error_detail: str | None = None
    extracted_evidence: VerifiedAp2Evidence | None = None
