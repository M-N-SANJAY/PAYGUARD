"""Contract boundary tests for the payguard.ap2.v1 stdin/stdout JSON adapter."""

from __future__ import annotations

import json

from payguard_ap2.adapter import PayguardAp2Adapter
from payguard_ap2.contracts import CONTRACT_VERSION
from payguard_ap2.fixtures import build_direct_ap2_bundle


def test_adapter_round_trip_valid_bundle() -> None:
    bundle = build_direct_ap2_bundle(request_id="req-rt-1", tx_id="TX_RT_1")
    raw_out = PayguardAp2Adapter().process_json(bundle.model_dump_json())
    data = json.loads(raw_out)
    assert data["contract_version"] == CONTRACT_VERSION
    assert data["request_id"] == "req-rt-1"
    assert data["tx_id"] == "TX_RT_1"
    assert data["verified"] is True
    assert data["error_codes"] == []
    assert data["extracted_evidence"] is not None


def test_adapter_rejects_malformed_json() -> None:
    raw_out = PayguardAp2Adapter().process_json("{not valid json")
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["error_codes"] == ["CONTRACT_VALIDATION_ERROR"]
    assert data["extracted_evidence"] is None


def test_adapter_rejects_non_object_json() -> None:
    raw_out = PayguardAp2Adapter().process_json('["array", 123]')
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["error_codes"] == ["CONTRACT_VALIDATION_ERROR"]


def test_adapter_rejects_missing_mandatory_field() -> None:
    bundle = build_direct_ap2_bundle(request_id="req-miss-1", tx_id="TX_MISS_1").model_dump()
    del bundle["artifacts"]["checkout_jwt"]
    raw_out = PayguardAp2Adapter().process_json(json.dumps(bundle))
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["request_id"] == "req-miss-1"
    assert data["tx_id"] == "TX_MISS_1"
    assert data["error_codes"] == ["CONTRACT_VALIDATION_ERROR"]


def test_adapter_rejects_extra_unknown_field() -> None:
    bundle = build_direct_ap2_bundle(request_id="req-extra-1", tx_id="TX_EXTRA_1").model_dump()
    bundle["bypass_authorization"] = True
    raw_out = PayguardAp2Adapter().process_json(json.dumps(bundle))
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["request_id"] == "req-extra-1"
    assert data["tx_id"] == "TX_EXTRA_1"
    assert data["error_codes"] == ["CONTRACT_VALIDATION_ERROR"]


def test_adapter_rejects_unsupported_contract_version() -> None:
    bundle = build_direct_ap2_bundle(request_id="req-ver-1", tx_id="TX_VER_1").model_dump()
    bundle["contract_version"] = "payguard.ap2.v99"
    raw_out = PayguardAp2Adapter().process_json(json.dumps(bundle))
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["request_id"] == "req-ver-1"
    assert data["tx_id"] == "TX_VER_1"
    assert data["error_codes"] == ["UNSUPPORTED_CONTRACT_VERSION"]


def test_adapter_rejects_wrong_field_type_strict() -> None:
    bundle = build_direct_ap2_bundle(request_id="req-type-1", tx_id="TX_TYPE_1").model_dump()
    # strict=True must reject numeric string in place of int.
    bundle["evaluation_unix_ts"] = "1777633200"
    raw_out = PayguardAp2Adapter().process_json(json.dumps(bundle))
    data = json.loads(raw_out)
    assert data["verified"] is False
    assert data["error_codes"] == ["CONTRACT_VALIDATION_ERROR"]
