"""Cross-repository AP2 Human-Present E2E driver invoked by Go's isolated testpg harness.

Drives the ACTUAL official Google AP2 sample role implementations in ``C:\\dev\\AP2``:
- ``roles.merchant_agent.tools.create_checkout`` / ``storage``
- ``roles.credentials_provider_agent.account_manager``
- ``roles.merchant_payment_processor_agent.tools.initiate_payment`` (with ``PAYGUARD_ENABLED=true``)
- ``payguard_ap2.processor_bridge`` -> Ed25519-signed HTTP ``POST /v1/payments/ap2/execute``
  and ``POST /v1/payments/{tx_id}/ap2/receipt``

Reads JSON config from stdin (gateway URL, temp dir, agent Ed25519 key, mission ID, etc.),
executes the requested AP2 scenario, and prints a structured JSON result on stdout.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from a2a.types import Part, Task, TaskState, TaskStatus
from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.mandate import MandateClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK


class _FakeUpdater:
    """Minimal TaskUpdater capture implementing the A2A TaskUpdater surface used by AP2 tools."""

    def __init__(self, context_id: str, task_id: str):
        self.context_id = context_id
        self.task_id = task_id
        self.artifacts: list[list[Part]] = []
        self.state: str = ""
        self.message: Any = None

    def new_agent_message(self, parts: list[Part]):
        m = MagicMock()
        m.parts = parts
        return m

    async def add_artifact(self, parts: list[Part]) -> None:
        self.artifacts.append(parts)

    async def complete(self, message=None) -> None:
        self.state = "completed"
        self.message = message

    async def failed(self, message=None) -> None:
        self.state = "failed"
        self.message = message

    async def requires_input(self, message=None) -> None:
        self.state = "input_required"
        self.message = message

    async def update_status(self, state, message=None) -> None:
        self.state = str(state).split(".")[-1]
        self.message = message


def _extract_artifacts_dicts(artifacts: list[list[Part]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for group in artifacts:
        for part in group:
            root = getattr(part, "root", part)
            if hasattr(root, "data") and isinstance(root.data, dict):
                out.update(root.data)
    return out


def _extract_message_text_and_data(msg: Any) -> tuple[str, dict[str, Any]]:
    texts: list[str] = []
    data: dict[str, Any] = {}
    if msg and getattr(msg, "parts", None):
        for part in msg.parts:
            root = getattr(part, "root", part)
            if hasattr(root, "text") and root.text:
                texts.append(root.text)
            elif hasattr(root, "data") and isinstance(root.data, dict):
                data.update(root.data)
    return " | ".join(texts), data


def _load_or_create_user_jwk(priv_path: Path, pub_path: Path) -> JWK:
    if priv_path.exists():
        raw = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    else:
        raw = ec.generate_private_key(ec.SECP256R1())
        priv_path.parent.mkdir(parents=True, exist_ok=True)
        priv_path.write_bytes(
            raw.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        pub_path.write_bytes(
            raw.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    d = json.loads(JWK.from_pyca(raw).export())
    d["kid"] = "user-key-1"
    return JWK.from_json(json.dumps(d))


def _ensure_ap2_imports(ap2_root: str) -> None:
    src_dir = str(Path(ap2_root) / "code" / "samples" / "python" / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def _setup_env(cfg: dict[str, Any]) -> None:
    for k, v in (cfg.get("env") or {}).items():
        os.environ[k] = str(v)


def _create_merchant_checkout_and_mandates(
    cfg: dict[str, Any],
    *,
    amount_usd: float,
    currency: str = "USD",
    payee_override: dict[str, str] | None = None,
    checkout_hash_override: str | None = None,
    payment_amount_override: int | None = None,
    tamper_payment_sig: bool = False,
    expire_mandates: bool = False,
    wrong_user_key: bool = False,
    cart_id: str | None = None,
    item_label: str = "SuperShoe Limited Edition Gold",
) -> dict[str, Any]:
    from common.constants import AGENT_PROVIDER_KEY_PATH, AGENT_PROVIDER_PUB_PATH
    from roles.merchant_agent import storage as merchant_storage
    from roles.merchant_agent import tools as merchant_tools

    cid = cart_id or f"cart_{uuid.uuid4().hex[:10]}"
    ctx_id = f"ctx_{uuid.uuid4().hex[:10]}"

    # Populate merchant's real cart storage (same structure catalog_agent creates).
    merchant_storage.set_cart_data(
        cid,
        {"item_label": item_label, "amount": amount_usd, "currency": currency},
    )

    upd = _FakeUpdater(ctx_id, f"task_chk_{uuid.uuid4().hex[:8]}")
    asyncio.run(
        merchant_tools.create_checkout(
            data_parts=[{"cart_id": cid}],
            updater=upd,
            current_task=None,
        )
    )
    if upd.state != "completed":
        raise RuntimeError(f"merchant create_checkout failed: {upd.state}")
    chk_data = _extract_artifacts_dicts(upd.artifacts)["ap2.checkout"]
    checkout_jwt = chk_data["checkout_jwt"]
    checkout_hash = chk_data["checkout_hash"]
    amount_cents = int(chk_data["amount_cents"])

    user_key = _load_or_create_user_jwk(AGENT_PROVIDER_KEY_PATH, AGENT_PROVIDER_PUB_PATH)
    signer_key = user_key
    if wrong_user_key:
        rogue = ec.generate_private_key(ec.SECP256R1())
        rd = json.loads(JWK.from_pyca(rogue).export())
        rd["kid"] = "rogue-user-key"
        signer_key = JWK.from_json(json.dumps(rd))

    now = int(time.time())
    iat = now - 7200 if expire_mandates else now - 5
    exp = now - 3600 if expire_mandates else now + 3600

    chk_mandate_model = CheckoutMandate(
        checkout_jwt=checkout_jwt,
        checkout_hash=checkout_hash_override or checkout_hash,
        iat=iat,
        exp=exp,
    )
    chk_mandate_sdjwt = MandateClient().create(payloads=[chk_mandate_model], issuer_key=signer_key)

    payee_dict = payee_override or {
        "id": "merchant_1",
        "name": "Generic Merchant",
        "website": "https://demo-merchant.example",
    }
    pay_mandate_model = PaymentMandate(
        transaction_id=checkout_hash_override or checkout_hash,
        payee=Merchant(**payee_dict),
        payment_amount=Amount(
            amount=payment_amount_override if payment_amount_override is not None else amount_cents,
            currency=currency,
        ),
        payment_instrument=PaymentInstrument(type="card", id="stub", description="Card ***4242"),
        iat=iat,
        exp=exp,
    )
    pay_mandate_sdjwt = MandateClient().create(payloads=[pay_mandate_model], issuer_key=signer_key)

    if tamper_payment_sig:
        parts = pay_mandate_sdjwt.split("~")
        jwt_parts = parts[0].split(".")
        sig = jwt_parts[2]
        flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
        jwt_parts[2] = flipped
        parts[0] = ".".join(jwt_parts)
        pay_mandate_sdjwt = "~".join(parts)

    return {
        "context_id": ctx_id,
        "cart_id": cid,
        "checkout_jwt": checkout_jwt,
        "checkout_hash": checkout_hash,
        "amount_cents": amount_cents,
        "currency": currency,
        "checkout_mandate_sdjwt": chk_mandate_sdjwt,
        "payment_mandate_sdjwt": pay_mandate_sdjwt,
    }


def _seed_credentials_provider(transaction_id: str) -> dict[str, Any]:
    """Bind sample card credential in AP2's real account_manager (contains fake DPAN/cryptogram)."""
    from roles.credentials_provider_agent import account_manager

    account_manager.create_token("bugsbunny@gmail.com", "American Express ending in 4444")
    account_manager.update_token_by_transaction_id(transaction_id)
    return account_manager.get_credentials_by_transaction_id(transaction_id) or {}


def _invoke_mpp(
    *,
    context_id: str,
    task_id: str,
    payment_mandate_sdjwt: str,
    checkout_mandate_sdjwt: str,
    checkout_hash: str,
    expected_total_minor: int | None,
    challenge_response: str | None = None,
    approval_token: str | None = None,
    current_task: Task | None = None,
    raw_cred_for_cp_mock: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from common.constants import CHECKOUT_MANDATE_SD_JWT_KEY, PAYMENT_MANDATE_SD_JWT_KEY
    from roles.merchant_payment_processor_agent import tools as mpp_tools

    # Patch the remote A2A call to CP so single-process driver runs AP2's real
    # credentials_provider_agent.account_manager without needing 4 background HTTP ports.
    orig_req_cp = mpp_tools._request_payment_credential
    orig_send_cp = mpp_tools._send_payment_receipt_to_credentials_provider
    received_receipts: list[dict[str, Any]] = []

    async def _local_cp_cred(_pm_sdjwt, _cp, _upd, _dbg=False):
        return raw_cred_for_cp_mock or {
            "type": "CARD",
            "token": "1111000000000000",
            "cryptogram": "fake_cryptogram_abc123",
        }

    async def _local_cp_receipt(receipt, _cp, _upd, _dbg=False):
        received_receipts.append(receipt.model_dump())

    mpp_tools._request_payment_credential = _local_cp_cred
    mpp_tools._send_payment_receipt_to_credentials_provider = _local_cp_receipt

    try:
        data_parts: list[dict[str, Any]] = [
            {PAYMENT_MANDATE_SD_JWT_KEY: payment_mandate_sdjwt},
            {CHECKOUT_MANDATE_SD_JWT_KEY: checkout_mandate_sdjwt},
            {"checkout_jwt_hash": checkout_hash},
        ]
        if expected_total_minor is not None:
            data_parts.append({"expected_total_minor": expected_total_minor})
        if challenge_response is not None:
            data_parts.append({"challenge_response": challenge_response})
        if approval_token is not None:
            data_parts.append({"payguard_approval_token": approval_token})

        upd = _FakeUpdater(context_id, task_id)
        asyncio.run(
            mpp_tools.initiate_payment(
                data_parts=data_parts,
                updater=upd,
                current_task=current_task,
            )
        )
        msg_text, msg_data = _extract_message_text_and_data(upd.message)
        art_data = _extract_artifacts_dicts(upd.artifacts)
        return {
            "state": upd.state,
            "message_text": msg_text,
            "message_data": msg_data,
            "artifacts": art_data,
            "cp_receipts": received_receipts,
        }
    finally:
        mpp_tools._request_payment_credential = orig_req_cp
        mpp_tools._send_payment_receipt_to_credentials_provider = orig_send_cp


def main() -> None:
    cfg = json.loads(sys.stdin.read())
    _setup_env(cfg)
    _ensure_ap2_imports(cfg["ap2_root"])

    action = cfg["action"]
    if action == "export_keys":
        from common.constants import AGENT_PROVIDER_KEY_PATH, AGENT_PROVIDER_PUB_PATH
        from roles.merchant_agent import tools as merchant_tools

        user_jwk = _load_or_create_user_jwk(AGENT_PROVIDER_KEY_PATH, AGENT_PROVIDER_PUB_PATH)
        m_priv = merchant_tools._get_merchant_signing_key()
        m_jwk = json.loads(JWK.from_pyca(m_priv.public_key()).export_public())
        print(
            json.dumps(
                {
                    "user_public_jwk": json.loads(user_jwk.export_public()),
                    "merchant_public_jwk": m_jwk,
                }
            )
        )
        return

    if action == "mint":
        bundle = _create_merchant_checkout_and_mandates(
            cfg,
            amount_usd=float(cfg["amount_usd"]),
            currency=cfg.get("currency", "USD"),
            payee_override=cfg.get("payee_override"),
            checkout_hash_override=cfg.get("checkout_hash_override"),
            payment_amount_override=cfg.get("payment_amount_override"),
            tamper_payment_sig=bool(cfg.get("tamper_payment_sig", False)),
            expire_mandates=bool(cfg.get("expire_mandates", False)),
            wrong_user_key=bool(cfg.get("wrong_user_key", False)),
        )
        _seed_credentials_provider(bundle["checkout_hash"])
        print(json.dumps(bundle))
        return

    if action == "invoke_mpp":
        raw_cred = _seed_credentials_provider(cfg["checkout_hash"])
        cur_task = None
        if cfg.get("is_resume"):
            from roles.merchant_payment_processor_agent import tools as mpp_tools

            if cfg.get("seed_pending_tx_id"):
                entry = {
                    "tx_id": cfg["seed_pending_tx_id"],
                    "checkout_mandate_sdjwt": cfg["checkout_mandate_sdjwt"],
                    "expected_total_minor": cfg.get("expected_total_minor"),
                }
                mpp_tools._PENDING_PAYGUARD_TASKS[cfg["task_id"]] = entry
                mpp_tools._PENDING_PAYGUARD_TASKS[cfg["context_id"]] = entry
            cur_task = Task(
                id=cfg["task_id"],
                context_id=cfg["context_id"],
                status=TaskStatus(state=TaskState.input_required),
            )
        res = _invoke_mpp(
            context_id=cfg["context_id"],
            task_id=cfg["task_id"],
            payment_mandate_sdjwt=cfg["payment_mandate_sdjwt"],
            checkout_mandate_sdjwt=cfg["checkout_mandate_sdjwt"],
            checkout_hash=cfg["checkout_hash"],
            expected_total_minor=cfg.get("expected_total_minor"),
            challenge_response=cfg.get("challenge_response"),
            approval_token=cfg.get("approval_token"),
            current_task=cur_task,
            raw_cred_for_cp_mock=raw_cred,
        )
        print(json.dumps(res))
        return

    raise ValueError(f"Unknown action: {action!r}")


if __name__ == "__main__":
    main()
