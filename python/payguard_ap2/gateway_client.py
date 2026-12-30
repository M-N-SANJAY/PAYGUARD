"""Authenticated HTTP client for PAYGUARD Go gateway AP2 endpoints.

Implements PAYGUARD's exact Ed25519 request-signing protocol (``payguard.agent-sig.v1``),
matching ``gateway/internal/crypto/canonical.go`` and ``ed25519_sig.go`` byte-for-byte.
Uses Python standard library HTTP plus ``cryptography`` (no extra runtime dependencies).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

AGENT_SIG_SCHEMA_VERSION = "payguard.agent-sig.v1"


def _normalize_text(s: str) -> str:
    n = unicodedata.normalize("NFC", s)
    return n.replace("\r\n", "\n") if "\r\n" in n else n


def _canonical_encode_value(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        raise ValueError("Floating-point values are forbidden in canonical security payloads")
    if isinstance(val, str):
        return json.dumps(_normalize_text(val), ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ",".join(_canonical_encode_value(x) for x in val) + "]"
    if isinstance(val, dict):
        normalized: dict[str, Any] = {}
        for k, v in val.items():
            nk = _normalize_text(str(k))
            if nk in normalized:
                raise ValueError(f"Duplicate object key after NFC normalization: {nk!r}")
            normalized[nk] = v
        items = [
            f"{json.dumps(k, ensure_ascii=False)}:{_canonical_encode_value(normalized[k])}"
            for k in sorted(normalized.keys())
        ]
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported canonical JSON value type: {type(val).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` using PAYGUARD deterministic canonical JSON (UTF-8, NFC, sorted keys)."""
    return _canonical_encode_value(obj).encode("utf-8")


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def load_ed25519_private_key(
    *,
    private_key_path: str | None = None,
    private_key_b64: str | None = None,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file or base64/hex 32-byte seed."""
    if private_key_b64:
        raw = private_key_b64.strip()
        if len(raw) == 64:
            try:
                seed = bytes.fromhex(raw)
                return Ed25519PrivateKey.from_private_bytes(seed)
            except ValueError:
                pass
        padded = raw + "=" * ((4 - len(raw) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        if len(decoded) == 32:
            return Ed25519PrivateKey.from_private_bytes(decoded)
        if len(decoded) == 64:
            return Ed25519PrivateKey.from_private_bytes(decoded[:32])
        raise ValueError("PAYGUARD Ed25519 key must decode to a 32-byte seed or 64-byte key")

    if not private_key_path:
        raise ValueError("Either private_key_path or private_key_b64 is required")

    data = Path(private_key_path).read_bytes()
    text = data.decode("utf-8", errors="ignore").strip()
    if "BEGIN " in text:
        loaded = load_pem_private_key(data, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Provided PEM key is not an Ed25519 private key")
        return loaded

    # Raw 32-byte seed or hex/base64 encoded seed.
    if len(data) == 32:
        return Ed25519PrivateKey.from_private_bytes(data)
    if len(text) == 64:
        try:
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
        except ValueError:
            pass
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    decoded = base64.urlsafe_b64decode(padded)
    if len(decoded) >= 32:
        return Ed25519PrivateKey.from_private_bytes(decoded[:32])
    raise ValueError(f"Unsupported Ed25519 private key format in {private_key_path}")


class PayguardGatewayError(RuntimeError):
    """Structured HTTP or transport failure from PAYGUARD gateway (secrets redacted)."""

    def __init__(self, status_code: int, message: str, body: dict[str, Any] | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.body = body or {}


@dataclass(frozen=True)
class PayguardGatewayConfig:
    """Connection and signing settings for the authenticated PAYGUARD gateway client."""

    gateway_url: str
    agent_id: str
    key_id: str
    private_key: Ed25519PrivateKey
    timeout_secs: float = 30.0

    @classmethod
    def from_env(cls) -> PayguardGatewayConfig:
        url = os.environ.get("PAYGUARD_GATEWAY_URL", "http://127.0.0.1:8080").rstrip("/")
        agent_id = os.environ.get("PAYGUARD_AGENT_ID", "").strip()
        key_id = os.environ.get("PAYGUARD_AGENT_KEY_ID", "").strip()
        priv_path = os.environ.get("PAYGUARD_AGENT_ED25519_PRIVATE_KEY_PATH", "").strip() or None
        priv_b64 = os.environ.get("PAYGUARD_AGENT_ED25519_PRIVATE_KEY_B64", "").strip() or None
        timeout_raw = os.environ.get("PAYGUARD_HTTP_TIMEOUT_SECS", "30").strip()
        if not agent_id or not key_id:
            raise ValueError(
                "PAYGUARD_AGENT_ID and PAYGUARD_AGENT_KEY_ID are required "
                "when PAYGUARD_ENABLED=true"
            )
        if not priv_path and not priv_b64:
            raise ValueError(
                "PAYGUARD_AGENT_ED25519_PRIVATE_KEY_PATH or PAYGUARD_AGENT_ED25519_PRIVATE_KEY_B64 "
                "is required when PAYGUARD_ENABLED=true"
            )
        priv = load_ed25519_private_key(private_key_path=priv_path, private_key_b64=priv_b64)
        return cls(
            gateway_url=url,
            agent_id=agent_id,
            key_id=key_id,
            private_key=priv,
            timeout_secs=float(timeout_raw),
        )


class PayguardGatewayClient:
    """Ed25519-authenticated client for PAYGUARD's AP2 payment intake & receipt endpoints."""

    def __init__(self, config: PayguardGatewayConfig):
        self._cfg = config

    def sign_request_headers(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        content_type: str = "application/json",
        timestamp_unix: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        ts = int(time.time()) if timestamp_unix is None else int(timestamp_unix)
        req_nonce = secrets.token_urlsafe(18) if nonce is None else nonce
        payload = {
            "schema_version": AGENT_SIG_SCHEMA_VERSION,
            "agent_id": self._cfg.agent_id,
            "key_id": self._cfg.key_id,
            "timestamp_unix": ts,
            "nonce": req_nonce,
            "method": method.upper().strip(),
            "path": path,
            "content_type": content_type.strip() if body else content_type.strip(),
            "body_sha256_hex": hashlib.sha256(body).hexdigest(),
        }
        sig_bytes = self._cfg.private_key.sign(canonical_json_bytes(payload))
        return {
            "Content-Type": content_type,
            "X-Payguard-Agent-Id": self._cfg.agent_id,
            "X-Payguard-Key-Id": self._cfg.key_id,
            "X-Payguard-Timestamp": str(ts),
            "X-Payguard-Nonce": req_nonce,
            "X-Payguard-Signature": _b64url_nopad(sig_bytes),
        }

    def _request_json(
        self,
        method: str,
        path: str,
        body_obj: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body_bytes = b""
        if body_obj is not None:
            body_bytes = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
        headers = self.sign_request_headers(
            method=method,
            path=path,
            body=body_bytes,
            content_type="application/json",
        )
        url = self._cfg.gateway_url + path
        req = urllib.request.Request(
            url,
            data=body_bytes if method.upper() != "GET" else None,
            headers=headers,
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req, timeout=self._cfg.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_raw = exc.read().decode("utf-8", errors="replace")
            parsed: dict[str, Any] | None = None
            try:
                val = json.loads(err_raw)
                if isinstance(val, dict):
                    parsed = val
            except json.JSONDecodeError:
                pass
            code = (parsed or {}).get("error_code", f"HTTP_{exc.code}")
            msg = (parsed or {}).get("message", err_raw[:256])
            raise PayguardGatewayError(
                exc.code, f"PAYGUARD gateway returned {exc.code} ({code}): {msg}", parsed
            ) from exc
        except urllib.error.URLError as exc:
            raise PayguardGatewayError(
                503, f"PAYGUARD gateway unreachable at {self._cfg.gateway_url}: {exc.reason}"
            ) from exc

    def execute_ap2_payment(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Submit an AP2 payment to PAYGUARD's mandatory execution-control endpoint."""
        return self._request_json("POST", "/v1/payments/ap2/execute", payload)

    def record_ap2_receipt(self, tx_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Associate an AP2 Payment/Checkout Receipt with an existing PAYGUARD transaction."""
        return self._request_json("POST", f"/v1/payments/{tx_id}/ap2/receipt", payload)

    def get_payment_attempt(self, tx_id: str) -> dict[str, Any]:
        """Fetch an agent-owned payment attempt status from PAYGUARD."""
        return self._request_json("GET", f"/v1/payments/{tx_id}", None)
