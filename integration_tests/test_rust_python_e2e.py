"""Cross-language end-to-end tests invoking compiled Rust CLI + Python AP2 adapter.

Valid/active scenarios mint fresh AP2 bundles anchored to the real host UTC clock
so the CLI's trusted-clock boundary evaluates them legitimately without bypassing
expiry checks. Deterministic May 1, 2026 fixtures are retained for negative/expiry
tests proving forged request timestamps cannot bypass real-time expiration.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import time
from pathlib import Path

from payguard_ap2.fixtures import (
    build_autonomous_ap2_bundle,
    build_direct_ap2_bundle,
    default_concert_ticket_line_item,
    default_synthetic_keys,
    tamper_jwt_payload,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
CLI_BIN = WORKSPACE_ROOT / "target" / "debug" / "payguard.exe"
AP2_FIXTURES = WORKSPACE_ROOT / "fixtures" / "ap2"


def _sha256_b64url(data: str) -> str:
    digest = hashlib.sha256(data.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _run_evaluate_bundle(
    tmp_path: Path,
    *,
    filename: str,
    bundle: dict,
    expected_total_paise: int = 100_000,
    unit_price_paise: int = 50_000,
    quantity: int = 2,
    request_eval_ts: int | None = None,
) -> dict:
    assert CLI_BIN.is_file(), f"Compiled CLI binary not found at {CLI_BIN}. Run cargo build first."
    final_total = unit_price_paise * quantity
    checkout_hash = _sha256_b64url(bundle["artifacts"]["checkout_jwt"])

    req = {
        "tx_id": bundle["tx_id"],
        "idempotency_key": f"IDEM_E2E_{bundle['tx_id']}",
        "claimed_agent_id": "AGENT_001",
        "mission_id": "MISSION_001",
        "expected_mission_version": 1,
        "merchant_id": "MERCHANT_AMAZON_IN",
        "checkout_domain": "https://amazon.in",
        "payee_id": "PAYEE_AMAZON_IN_001",
        "currency": "INR",
        "expected_total_paise": expected_total_paise,
        "line_items": [
            {
                "item_id": "TKT-CONCERT-STD",
                "title": "Concert Ticket Standard",
                "quantity": quantity,
                "unit_price_paise": unit_price_paise,
            }
        ],
        "price_breakdown": {
            "items_subtotal_paise": final_total,
            "tax_paise": 0,
            "shipping_paise": 0,
            "fees": [],
            "discount_paise": 0,
            "final_payable_paise": final_total,
        },
        "checkout_hash": checkout_hash,
        "evaluation_unix_ts": (
            request_eval_ts if request_eval_ts is not None else bundle["evaluation_unix_ts"]
        ),
        "approval_token": None,
        "untrusted_agent_context": None,
        "ap2_bundle": bundle,
    }
    req_path = tmp_path / filename
    req_path.write_text(json.dumps(req, indent=2), encoding="utf-8")

    proc = subprocess.run(
        [str(CLI_BIN), "evaluate", "--request-file", str(req_path), "--json"],
        cwd=str(WORKSPACE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed: {proc.stderr}"
    return json.loads(proc.stdout)


def _runtime_window() -> tuple[int, int, int]:
    now = int(time.time())
    return now - 300, now, now + 3600


def test_e2e_valid_direct_ap2_allows_and_issues_permit(tmp_path: Path) -> None:
    iat, now, exp = _runtime_window()
    bundle = build_direct_ap2_bundle(
        request_id="req-e2e-direct",
        tx_id="TX_E2E_DIRECT_001",
        issued_at_unix_ts=iat,
        evaluation_unix_ts=now,
        expires_at_unix_ts=exp,
    ).model_dump()
    resp = _run_evaluate_bundle(tmp_path, filename="direct_valid.json", bundle=bundle)
    assert resp["decision"] == "ALLOW"
    assert resp["ap2_verified"] is True
    assert resp["permit"] is not None
    assert resp["permit"]["expires_at_unix_ts"] <= exp


def test_e2e_valid_autonomous_ap2_allows_and_caps_permit_expiry(tmp_path: Path) -> None:
    now = int(time.time())
    short_exp = now + 90  # Shorter than MISSION_001 permit_ttl_secs (300s).
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-auto",
        tx_id="TX_E2E_AUTO_001",
        issued_at_unix_ts=now - 60,
        evaluation_unix_ts=now,
        expires_at_unix_ts=short_exp,
    ).model_dump()
    resp = _run_evaluate_bundle(tmp_path, filename="auto_valid.json", bundle=bundle)
    assert resp["decision"] == "ALLOW"
    assert resp["ap2_verified"] is True
    assert resp["permit"] is not None
    assert resp["permit"]["expires_at_unix_ts"] == short_exp


def test_e2e_autonomous_ap2_verified_but_4pct_drift_asks_user(tmp_path: Path) -> None:
    # Proves Python returning verified=True does NOT bypass Rust price drift policy.
    iat, now, exp = _runtime_window()
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-drift",
        tx_id="TX_E2E_DRIFT_001",
        line_items=[default_concert_ticket_line_item(quantity=2, unit_price_minor=52_000)],
        open_amount_max_minor=160_000,
        issued_at_unix_ts=iat,
        evaluation_unix_ts=now,
        expires_at_unix_ts=exp,
    ).model_dump()
    resp = _run_evaluate_bundle(
        tmp_path,
        filename="auto_drift.json",
        bundle=bundle,
        expected_total_paise=100_000,
        unit_price_paise=52_000,
        quantity=2,
    )
    assert resp["ap2_verified"] is True
    assert resp["decision"] == "ASK_USER"
    assert "PRICE_DRIFT_EXCEEDED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_autonomous_ap2_exceeding_mission_limit_blocked(tmp_path: Path) -> None:
    # AP2 OpenPaymentMandate permits ₹2,500, but PAYGUARD MISSION_001 caps ₹1,600 / ₹800 per item.
    iat, now, exp = _runtime_window()
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-over-mission",
        tx_id="TX_E2E_OVER_MISSION_001",
        line_items=[default_concert_ticket_line_item(quantity=2, unit_price_minor=90_000)],
        open_amount_max_minor=250_000,
        issued_at_unix_ts=iat,
        evaluation_unix_ts=now,
        expires_at_unix_ts=exp,
    ).model_dump()
    resp = _run_evaluate_bundle(
        tmp_path,
        filename="auto_over_mission.json",
        bundle=bundle,
        expected_total_paise=180_000,
        unit_price_paise=90_000,
        quantity=2,
    )
    assert resp["ap2_verified"] is True
    assert resp["decision"] == "BLOCK"
    assert "TOTAL_BUDGET_EXCEEDED" in resp["reason_codes"]
    assert "UNIT_PRICE_EXCEEDED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_tampered_ap2_checkout_jwt_blocked(tmp_path: Path) -> None:
    iat, now, exp = _runtime_window()
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-tampered",
        tx_id="TX_E2E_TAMPERED_001",
        issued_at_unix_ts=iat,
        evaluation_unix_ts=now,
        expires_at_unix_ts=exp,
    ).model_dump()
    bundle["artifacts"]["checkout_jwt"] = tamper_jwt_payload(
        bundle["artifacts"]["checkout_jwt"],
        "totals",
        [
            {"type": "subtotal", "amount": 150_000, "display_text": "Tampered subtotal"},
            {"type": "total", "amount": 150_000, "display_text": "Tampered total"},
        ],
    )
    resp = _run_evaluate_bundle(tmp_path, filename="auto_tampered.json", bundle=bundle)
    assert resp["ap2_verified"] is False
    assert resp["decision"] == "BLOCK"
    assert "AP2_VERIFICATION_FAILED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_expired_ap2_mandate_blocked(tmp_path: Path) -> None:
    bundle = json.loads((AP2_FIXTURES / "expired_autonomous_bundle.json").read_text("utf-8"))
    resp = _run_evaluate_bundle(tmp_path, filename="auto_expired.json", bundle=bundle)
    assert resp["ap2_verified"] is False
    assert resp["decision"] == "BLOCK"
    assert "AP2_VERIFICATION_FAILED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_forged_request_timestamp_cannot_bypass_ap2_expiry(tmp_path: Path) -> None:
    # Deterministic May 1, 2026 valid bundle is expired on current host UTC clock;
    # forging evaluation_unix_ts = 1777633200 in both request and ap2_bundle must still BLOCK.
    bundle = json.loads((AP2_FIXTURES / "valid_autonomous_bundle.json").read_text("utf-8"))
    bundle["evaluation_unix_ts"] = 1_777_633_200
    resp = _run_evaluate_bundle(
        tmp_path,
        filename="auto_forged_past_ts.json",
        bundle=bundle,
        request_eval_ts=1_777_633_200,
    )
    assert resp["ap2_verified"] is False
    assert resp["decision"] == "BLOCK"
    assert "AP2_VERIFICATION_FAILED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_forged_future_timestamp_cannot_bypass_ap2_iat(tmp_path: Path) -> None:
    # Mandate issued 10 minutes in the future; forging request timestamp ahead must still BLOCK.
    now = int(time.time())
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-future-iat",
        tx_id="TX_E2E_FUTURE_IAT_001",
        issued_at_unix_ts=now + 600,
        evaluation_unix_ts=now + 700,
        expires_at_unix_ts=now + 3600,
    ).model_dump()
    resp = _run_evaluate_bundle(
        tmp_path,
        filename="auto_forged_future_ts.json",
        bundle=bundle,
        request_eval_ts=now + 700,
    )
    assert resp["ap2_verified"] is False
    assert resp["decision"] == "BLOCK"
    assert "AP2_VERIFICATION_FAILED" in resp["reason_codes"]
    assert resp["permit"] is None


def test_e2e_mismatched_agent_key_binding_blocked(tmp_path: Path) -> None:
    keys = default_synthetic_keys()
    iat, now, exp = _runtime_window()
    bundle = build_autonomous_ap2_bundle(
        request_id="req-e2e-bad-key",
        tx_id="TX_E2E_BAD_KEY_001",
        agent_signing_key=keys["agent_001"],
        expected_agent_key=keys["agent_002"],
        issued_at_unix_ts=iat,
        evaluation_unix_ts=now,
        expires_at_unix_ts=exp,
    ).model_dump()
    resp = _run_evaluate_bundle(tmp_path, filename="auto_bad_key.json", bundle=bundle)
    assert resp["ap2_verified"] is False
    assert resp["decision"] == "BLOCK"
    assert "AP2_VERIFICATION_FAILED" in resp["reason_codes"]
    assert resp["permit"] is None
