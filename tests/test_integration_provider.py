"""Integration: full HTTP path from MaskingService.mask to a vendor stub.

Unlike the in-memory FakeProviderTransport unit tests, this drives a real
httpx client with MockTransport, so the serialized request body is exactly
what a vendor would receive over the wire.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

from gw_masking import HttpProviderTransport, MaskingService, ModelGateway

from conftest import EMAIL_A, IDNO_A, PHONE_A


def test_http_vendor_never_receives_raw_values(service: MaskingService) -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = request.content.decode("utf-8")
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-http-1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "收到"}}],
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpProviderTransport("https://vendor.invalid/v1/chat/completions", client)
    gateway = ModelGateway(service, transport, model="vendor-x")

    messages = [
        {"role": "system", "content": "客服助手"},
        {"role": "user", "content": f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}"},
    ]
    result = gateway.complete(messages, "req-http-1")

    body = captured["body"]
    for raw in (PHONE_A, IDNO_A, EMAIL_A):
        assert raw not in body, f"raw value leaked over HTTP: {raw}"
    assert "[[PHONE_1]]" in body and "[[IDNO_1]]" in body and "[[EMAIL_1]]" in body

    sent = json.loads(body)
    import re

    token = re.compile(r"\[\[(?:PHONE|IDNO|EMAIL)_\d+\]\]")
    placeholders = sum(len(token.findall(message["content"])) for message in sent["messages"])
    assert placeholders == result.masked_entity_count == 3
    assert result.headers()["x_gw.masked_entity_count"] == "3"
    assert sent["metadata"]["masked_entity_count"] == 3
    assert sent["metadata"]["request_id"] == "req-http-1"
