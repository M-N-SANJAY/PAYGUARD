"""JSON boundary adapter for PAYGUARD Phase 1 local Rust <-> Python integration.

Note: stdin/stdout JSON is a Phase 1 local testing boundary, NOT a
production-secure distributed IPC service. Rust independently re-validates all
returned evidence and authorization constraints.
"""

from __future__ import annotations

import json

from pydantic import ValidationError

from payguard_ap2.contracts import (
    CONTRACT_VERSION,
    Ap2VerificationRequest,
    Ap2VerificationResponse,
)
from payguard_ap2.verification import verify_ap2_request


class PayguardAp2Adapter:
    """Strict fail-closed JSON request/response wrapper for AP2 verification."""

    def process_json(self, raw_json: str) -> str:
        """Parse, strictly validate, verify, and serialize the response JSON."""
        request_id = ""
        tx_id = ""
        try:
            parsed_raw = json.loads(raw_json)
        except (json.JSONDecodeError, TypeError) as exc:
            resp = Ap2VerificationResponse(
                contract_version=CONTRACT_VERSION,
                request_id=request_id,
                tx_id=tx_id,
                verified=False,
                error_codes=["CONTRACT_VALIDATION_ERROR"],
                error_detail=f"Malformed JSON request: {exc}",
                extracted_evidence=None,
            )
            return resp.model_dump_json()

        if not isinstance(parsed_raw, dict):
            resp = Ap2VerificationResponse(
                contract_version=CONTRACT_VERSION,
                request_id=request_id,
                tx_id=tx_id,
                verified=False,
                error_codes=["CONTRACT_VALIDATION_ERROR"],
                error_detail="Request payload must be a JSON object",
                extracted_evidence=None,
            )
            return resp.model_dump_json()

        if isinstance(parsed_raw.get("request_id"), str):
            request_id = parsed_raw["request_id"]
        if isinstance(parsed_raw.get("tx_id"), str):
            tx_id = parsed_raw["tx_id"]

        try:
            request = Ap2VerificationRequest.model_validate(parsed_raw)
        except ValidationError as exc:
            resp = Ap2VerificationResponse(
                contract_version=CONTRACT_VERSION,
                request_id=request_id,
                tx_id=tx_id,
                verified=False,
                error_codes=["CONTRACT_VALIDATION_ERROR"],
                error_detail=f"Schema validation failed: {exc}",
                extracted_evidence=None,
            )
            return resp.model_dump_json()

        response = verify_ap2_request(request)
        return response.model_dump_json()
