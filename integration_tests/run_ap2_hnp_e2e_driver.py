"""Cross-repository AP2 Human-Not-Present (HNP / AUTONOMOUS) E2E driver.

Exercises the ACTUAL AP2 v0.2 autonomous delegation chain (OpenCheckoutMandate ->
agent-signed CheckoutMandate and OpenPaymentMandate -> agent-signed PaymentMandate)
via:
- ``roles.merchant_payment_processor_mcp.server.initiate_payment``
- ``roles.merchant_agent_mcp.server.complete_checkout`` over a real localhost HTTP
  ``roles.merchant_payment_processor_mcp.trigger_server.TriggerHandler``
with ``PAYGUARD_ENABLED=true`` and a real PAYGUARD Go gateway + Rust worker + PostgreSQL.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_checkout_mandate import (
    AllowedMerchants,
    LineItemRequirements,
    LineItems,
    OpenCheckoutMandate,
)
from ap2.sdk.generated.open_checkout_mandate import Item as OpenItem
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
from ap2.sdk.sdjwt import compute_sd_hash, parse_token
from ap2.sdk.utils import compute_sha256_b64url
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK


def _setup_env(cfg: dict[str, Any]) -> None:
    for k, v in (cfg.get("env") or {}).items():
        os.environ[k] = str(v)


def _ensure_ap2_imports(ap2_root: str) -> None:
    src_dir = str(Path(ap2_root) / "code" / "samples" / "python" / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def _load_or_create_jwk(path: Path, pub_path: Path, kid: str) -> JWK:
    if path.exists():
        return JWK.from_json(path.read_text(encoding="utf-8"))
    raw = ec.generate_private_key(ec.SECP256R1())
    d = json.loads(JWK.from_pyca(raw).export())
    d["kid"] = kid
    key = JWK.from_json(json.dumps(d))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key.export(), encoding="utf-8")
    pub_path.write_text(key.export_public(), encoding="utf-8")
    return key


def _flip_sig_byte(jwt_or_sdjwt: str) -> str:
    """Flip one character in the JWS signature segment of a JWT or SD-JWT chain."""
    parts = jwt_or_sdjwt.split("~~")
    last_seg = parts[-1]
    tilde_parts = last_seg.split("~")
    jwt_parts = tilde_parts[0].split(".")
    sig = jwt_parts[2]
    jwt_parts[2] = ("A" if sig[0] != "A" else "B") + sig[1:]
    tilde_parts[0] = ".".join(jwt_parts)
    parts[-1] = "~".join(tilde_parts)
    return "~~".join(parts)


def _mint_hnp_token_entry(
    temp_db: Path,
    *,
    amount_cents: int,
    open_max_cents: int,
    currency: str = "USD",
    expected_total_minor: int | None = None,
    checkout_aud: str = "merchant",
    payment_aud: str = "credential-provider",
    override_checkout_nonce: str | None = None,
    override_payment_nonce: str | None = None,
    override_checkout_hash: str | None = None,
    override_conditional_tx_id: str | None = None,
    override_payment_tx_id: str | None = None,
    unlink_open_checkout: bool = False,
    override_payee_id: str | None = None,
    tamper_checkout_jwt: bool = False,
    tamper_mandate_sig: bool = False,
    use_wrong_agent_key: bool = False,
    used: bool = True,
) -> dict[str, Any]:
    user_key = _load_or_create_jwk(
        temp_db / "agent_provider_signing_key.pem",
        temp_db / "agent_provider_signing_key.pub",
        "agent-provider-key-1",
    )
    agent_key = _load_or_create_jwk(
        temp_db / "agent_signing_key.pem",
        temp_db / "agent_signing_key.pub",
        "agent-key-1",
    )
    merchant_key = _load_or_create_jwk(
        temp_db / "merchant_signing_key.pem",
        temp_db / "merchant_signing_key.pub",
        "merchant-key-1",
    )
    holder_key = agent_key
    if use_wrong_agent_key:
        rogue = ec.generate_private_key(ec.SECP256R1())
        rd = json.loads(JWK.from_pyca(rogue).export())
        rd["kid"] = "rogue-agent-key"
        holder_key = JWK.from_json(json.dumps(rd))

    agent_pub_dict = json.loads(agent_key.export_public())
    merchant = Merchant(
        id="merchant_1", name="Demo Merchant", website="https://demo-merchant.example"
    )
    payee = (
        Merchant(
            id=override_payee_id,
            name="Evil Payee",
            website="https://evil.example",
        )
        if override_payee_id
        else merchant
    )
    now = int(time.time())
    item_id = "supershoe_limited_edition_gold_0"

    open_chk = OpenCheckoutMandate(
        constraints=[
            LineItems(
                items=[
                    LineItemRequirements(
                        id="line_1",
                        acceptable_items=[
                            OpenItem(id=item_id, title="SuperShoe Limited Edition Gold")
                        ],
                        quantity=1,
                    )
                ]
            ),
            AllowedMerchants(allowed=[merchant]),
        ],
        cnf={"jwk": agent_pub_dict},
        iat=now - 5,
        exp=now + 3600,
    )
    client = MandateClient()
    open_chk_sdjwt = client.create(payloads=[open_chk], issuer_key=user_key)
    open_chk_hash = compute_sd_hash(parse_token(open_chk_sdjwt))

    if unlink_open_checkout:
        other_open = OpenCheckoutMandate(
            constraints=[
                LineItems(
                    items=[
                        LineItemRequirements(
                            id="line_other",
                            acceptable_items=[OpenItem(id="other_item_99", title="Other Product")],
                            quantity=1,
                        )
                    ]
                ),
                AllowedMerchants(allowed=[merchant]),
            ],
            cnf={"jwk": agent_pub_dict},
            iat=now - 5,
            exp=now + 3600,
        )
        other_sdjwt = client.create(payloads=[other_open], issuer_key=user_key)
        cond_tx_id = compute_sd_hash(parse_token(other_sdjwt))
    else:
        cond_tx_id = override_conditional_tx_id or open_chk_hash

    open_pay = OpenPaymentMandate(
        constraints=[
            AmountRange(currency=currency, min=0, max=open_max_cents),
            AllowedPayees(allowed=[payee]),
            PaymentReference(conditional_transaction_id=cond_tx_id),
        ],
        cnf={"jwk": agent_pub_dict},
        iat=now - 5,
        exp=now + 3600,
    )
    open_pay_sdjwt = client.create(payloads=[open_pay], issuer_key=user_key)

    checkout = Checkout(
        id=f"cart_{uuid.uuid4().hex[:8]}",
        merchant=merchant,
        line_items=[
            LineItem(
                id="li_1",
                item=Item(id=item_id, title="SuperShoe Limited Edition Gold", price=amount_cents),
                quantity=1,
                totals=[
                    Total(type="subtotal", amount=amount_cents),
                    Total(type="total", amount=amount_cents),
                ],
            )
        ],
        status=Status.ready_for_complete,
        currency=currency,
        totals=[
            Total(type="subtotal", amount=amount_cents),
            Total(type="total", amount=amount_cents),
        ],
        links=[Link(type="privacy_policy", url="https://demo-merchant.example/privacy")],
    )
    checkout_jwt = create_jwt(
        header={"alg": "ES256", "typ": "JWT", "kid": "merchant-key-1"},
        payload=checkout.model_dump(mode="json", exclude_none=True),
        private_key=merchant_key,
    )
    chk_jwt_hash = compute_sha256_b64url(checkout_jwt)
    chk_nonce = f"chk_nonce_{uuid.uuid4().hex[:16]}"
    pay_nonce = f"pay_nonce_{uuid.uuid4().hex[:16]}"

    chk_chain = client.present(
        holder_key=holder_key,
        mandate_token=open_chk_sdjwt,
        payloads=[
            CheckoutMandate(
                checkout_jwt=checkout_jwt,
                checkout_hash=override_checkout_hash or chk_jwt_hash,
            )
        ],
        nonce=chk_nonce,
        aud=checkout_aud,
    )
    pay_chain = client.present(
        holder_key=holder_key,
        mandate_token=open_pay_sdjwt,
        payloads=[
            PaymentMandate(
                transaction_id=override_payment_tx_id or chk_jwt_hash,
                payee=payee,
                payment_amount=Amount(amount=amount_cents, currency=currency),
                payment_instrument=PaymentInstrument(
                    type="card", id="stub", description="Card ****4242"
                ),
            )
        ],
        nonce=pay_nonce,
        aud=payment_aud,
    )

    if tamper_checkout_jwt:
        checkout_jwt = _flip_sig_byte(checkout_jwt)
    if tamper_mandate_sig:
        pay_chain = _flip_sig_byte(pay_chain)

    checkout_mandate_id = f"chk_{uuid.uuid4().hex[:12]}"
    (temp_db / f"{checkout_mandate_id}.sdjwt").write_text(chk_chain, encoding="ascii")

    payment_token = f"tok_{uuid.uuid4().hex}"
    token_store_path = Path(
        os.environ.get("AP2_TOKEN_STORE_PATH", str(temp_db / "ap2_token_store.json"))
    )
    store = (
        json.loads(token_store_path.read_text(encoding="utf-8"))
        if token_store_path.exists()
        else {}
    )
    entry: dict[str, Any] = {
        "token": payment_token,
        "used": used,
        "expires_at": now + 3600,
        "order_id": f"ord_{uuid.uuid4().hex[:8]}",
        "payment_mandate_chain": pay_chain,
        "payment_nonce": override_payment_nonce or pay_nonce,
        "checkout_mandate_chain": chk_chain,
        "checkout_nonce": override_checkout_nonce or chk_nonce,
        "checkout_jwt": checkout_jwt,
        "open_checkout_hash": open_chk_hash,
        "checkout_jwt_hash": chk_jwt_hash,
    }
    if expected_total_minor is not None:
        entry["expected_total_minor"] = int(expected_total_minor)
    store[payment_token] = entry
    token_store_path.write_text(json.dumps(store, indent=2), encoding="utf-8")
    return {
        "payment_token": payment_token,
        "checkout_mandate_id": checkout_mandate_id,
        "checkout_nonce": entry["checkout_nonce"],
        "checkout_jwt_hash": chk_jwt_hash,
        "open_checkout_hash": open_chk_hash,
    }


def _update_token_entry(
    temp_db: Path, payment_token: str, updates: dict[str, Any]
) -> dict[str, Any]:
    token_store_path = Path(
        os.environ.get("AP2_TOKEN_STORE_PATH", str(temp_db / "ap2_token_store.json"))
    )
    store = json.loads(token_store_path.read_text(encoding="utf-8"))
    entry = store[payment_token]
    for k, v in updates.items():
        if v is None:
            entry.pop(k, None)
        else:
            entry[k] = v
    store[payment_token] = entry
    token_store_path.write_text(json.dumps(store, indent=2), encoding="utf-8")
    return entry


def main() -> None:
    cfg = json.loads(sys.stdin.read())
    _setup_env(cfg)
    ap2_root = cfg["ap2_root"]
    _ensure_ap2_imports(ap2_root)
    temp_db = Path(cfg["env"]["TEMP_DB_DIR"])
    action = cfg["action"]

    if action == "export_keys":
        user_k = _load_or_create_jwk(
            temp_db / "agent_provider_signing_key.pem",
            temp_db / "agent_provider_signing_key.pub",
            "agent-provider-key-1",
        )
        agent_k = _load_or_create_jwk(
            temp_db / "agent_signing_key.pem",
            temp_db / "agent_signing_key.pub",
            "agent-key-1",
        )
        merch_k = _load_or_create_jwk(
            temp_db / "merchant_signing_key.pem",
            temp_db / "merchant_signing_key.pub",
            "merchant-key-1",
        )
        mpp_k = _load_or_create_jwk(
            temp_db / "merchant_payment_processor_signing_key.pem",
            temp_db / "merchant_payment_processor_signing_key.pub",
            "merchant-payment-processor-key-1",
        )
        print(
            json.dumps(
                {
                    "user_public_jwk": json.loads(user_k.export_public()),
                    "agent_public_jwk": json.loads(agent_k.export_public()),
                    "merchant_public_jwk": json.loads(merch_k.export_public()),
                    "mpp_public_jwk": json.loads(mpp_k.export_public()),
                }
            )
        )
        return

    if action == "mint_token":
        tok_info = _mint_hnp_token_entry(
            temp_db,
            amount_cents=int(cfg["amount_cents"]),
            open_max_cents=int(cfg["open_max_cents"]),
            currency=cfg.get("currency", "USD"),
            expected_total_minor=cfg.get("expected_total_minor"),
            checkout_aud=cfg.get("checkout_aud", "merchant"),
            payment_aud=cfg.get("payment_aud", "credential-provider"),
            override_checkout_nonce=cfg.get("override_checkout_nonce"),
            override_payment_nonce=cfg.get("override_payment_nonce"),
            override_checkout_hash=cfg.get("override_checkout_hash"),
            override_conditional_tx_id=cfg.get("override_conditional_tx_id"),
            override_payment_tx_id=cfg.get("override_payment_tx_id"),
            unlink_open_checkout=bool(cfg.get("unlink_open_checkout", False)),
            override_payee_id=cfg.get("override_payee_id"),
            tamper_checkout_jwt=bool(cfg.get("tamper_checkout_jwt", False)),
            tamper_mandate_sig=bool(cfg.get("tamper_mandate_sig", False)),
            use_wrong_agent_key=bool(cfg.get("use_wrong_agent_key", False)),
            used=bool(cfg.get("used", True)),
        )
        print(json.dumps(tok_info))
        return

    if action == "invoke_mpp":
        payment_token = cfg["payment_token"]
        if cfg.get("token_updates"):
            entry = _update_token_entry(temp_db, payment_token, cfg["token_updates"])
        else:
            token_store_path = Path(
                os.environ.get("AP2_TOKEN_STORE_PATH", str(temp_db / "ap2_token_store.json"))
            )
            entry = json.loads(token_store_path.read_text(encoding="utf-8"))[payment_token]

        from roles.merchant_payment_processor_mcp import server as mpp_mcp

        cp_receipts: list[str] = []

        async def _capture_cp(receipt: str) -> None:
            cp_receipts.append(receipt)

        mpp_mcp._send_payment_receipt_to_credentials_provider = _capture_cp
        res = asyncio.run(
            mpp_mcp.initiate_payment(
                payment_token=payment_token,
                checkout_jwt_hash=cfg.get("checkout_jwt_hash") or entry["checkout_jwt_hash"],
                open_checkout_hash=cfg.get("open_checkout_hash") or entry["open_checkout_hash"],
            )
        )
        res["cp_receipts"] = cp_receipts
        print(json.dumps(res))
        return

    if action == "invoke_merchant_complete_checkout_http":
        payment_token = cfg["payment_token"]
        checkout_mandate_id = cfg["checkout_mandate_id"]
        checkout_nonce = cfg["checkout_nonce"]
        if cfg.get("token_updates"):
            _update_token_entry(temp_db, payment_token, cfg["token_updates"])

        os.environ["FLOW"] = "card"
        mpp_dir = str(
            Path(ap2_root)
            / "code"
            / "samples"
            / "python"
            / "src"
            / "roles"
            / "merchant_payment_processor_mcp"
        )
        if mpp_dir not in sys.path:
            sys.path.insert(0, mpp_dir)

        import server as mpp_trigger_mod
        import trigger_server as mpp_trigger_http

        cp_receipts = []

        async def _capture_cp_http(receipt: str) -> None:
            cp_receipts.append(receipt)

        mpp_trigger_mod._send_payment_receipt_to_credentials_provider = _capture_cp_http
        httpd = mpp_trigger_http.ReuseHTTPServer(("127.0.0.1", 0), mpp_trigger_http.TriggerHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            mpp_url = f"http://127.0.0.1:{port}/initiate-payment"
            os.environ["MERCHANT_PAYMENT_PROCESSOR_INITIATE_PAYMENT_URL"] = mpp_url
            from roles.merchant_agent_mcp import server as merchant_mcp

            merchant_mcp.MERCHANT_PAYMENT_PROCESSOR_INITIATE_PAYMENT_URL = mpp_url
            try:
                out = asyncio.run(
                    merchant_mcp.complete_checkout(
                        payment_token=payment_token,
                        checkout_mandate_id=checkout_mandate_id,
                        checkout_nonce=checkout_nonce,
                    )
                )
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "result": out,
                            "cp_receipts": cp_receipts,
                            "mpp_url": mpp_url,
                        }
                    )
                )
            except Exception as exc:
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": str(exc),
                            "cp_receipts": cp_receipts,
                            "mpp_url": mpp_url,
                        }
                    )
                )
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)
        return

    if action == "run_case":
        tok_info = _mint_hnp_token_entry(
            temp_db,
            amount_cents=int(cfg["amount_cents"]),
            open_max_cents=int(cfg["open_max_cents"]),
            currency=cfg.get("currency", "USD"),
            use_wrong_agent_key=bool(cfg.get("use_wrong_agent_key", False)),
        )
        from roles.merchant_payment_processor_mcp import server as mpp_mcp

        async def _noop_cp(_receipt: str) -> None:
            return None

        mpp_mcp._send_payment_receipt_to_credentials_provider = _noop_cp
        res = asyncio.run(
            mpp_mcp.initiate_payment(
                payment_token=tok_info["payment_token"],
                checkout_jwt_hash=tok_info["checkout_jwt_hash"],
                open_checkout_hash=tok_info["open_checkout_hash"],
            )
        )
        print(json.dumps(res))
        return

    raise ValueError(f"Unknown action: {action!r}")


if __name__ == "__main__":
    main()
