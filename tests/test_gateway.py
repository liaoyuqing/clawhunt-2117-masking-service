"""Only masked messages may reach the provider transport."""
from __future__ import annotations

import json

import pytest

from gw_masking import FakeProviderTransport, MaskingService, ModelGateway, OutboundLeakError

from conftest import EMAIL_A, IDNO_A, PHONE_A, PLACEHOLDER_NOTICE


def test_provider_payload_contains_no_raw_values(service: MaskingService) -> None:
    transport = FakeProviderTransport()
    gateway = ModelGateway(service, transport)
    messages = [
        {"role": "system", "content": "客服助手"},
        {
            "role": "user",
            "content": f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}",
        },
    ]
    result = gateway.complete(messages, "req-gw-1")
    payload_text = json.dumps(result.provider_payload, ensure_ascii=False)
    for value in (PHONE_A, IDNO_A, EMAIL_A):
        assert value not in payload_text
    assert "[[PHONE_1]]" in payload_text
    assert "[[IDNO_1]]" in payload_text
    assert "[[EMAIL_1]]" in payload_text
    assert PLACEHOLDER_NOTICE in payload_text
    assert result.masked_entity_count == 3
    assert result.distinct_entity_count == 3
    assert len(transport.calls) == 1
    sent_text = json.dumps(transport.calls[0], ensure_ascii=False)
    for value in (PHONE_A, IDNO_A, EMAIL_A):
        assert value not in sent_text


def test_gateway_response_is_returned(service: MaskingService) -> None:
    gateway = ModelGateway(service)
    result = gateway.complete(
        [{"role": "user", "content": f"打 {PHONE_A}"}],
        "req-gw-2",
    )
    assert result.provider_response["choices"][0]["message"]["role"] == "assistant"
    assert result.provider_payload["metadata"]["request_id"] == "req-gw-2"
    assert result.provider_payload["metadata"]["masked_entity_count"] == 1


def test_outbound_guard_blocks_unmasked_payload(service: MaskingService, admin) -> None:
    transport = FakeProviderTransport()
    gateway = ModelGateway(service, transport)
    service.set_mask_enabled(False, admin, "P1 演练：验证出站防线")
    try:
        with pytest.raises(OutboundLeakError):
            gateway.complete(
                [{"role": "user", "content": f"打 {PHONE_A}"}],
                "req-gw-3",
            )
        assert transport.calls == []
    finally:
        service.set_mask_enabled(True, admin, "P1 演练结束：恢复脱敏")
