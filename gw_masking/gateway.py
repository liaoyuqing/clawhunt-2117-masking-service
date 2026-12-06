"""Outbound gateway path: mask first, guard, then call the provider.

``ModelGateway.complete`` is the only code path allowed to talk to a vendor.
It masks, re-scans the exact payload it will send, and refuses to send if a
raw value somehow survived. ``FakeProviderTransport`` captures payloads so
tests can assert the vendor never received original values.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any, Sequence, Mapping

from .detectors import Detector
from .errors import InvalidRequestError, OutboundLeakError
from .logging_redaction import get_logger
from .service import MaskingService

LOGGER = get_logger("gw_masking.gateway")


@dataclass(frozen=True)
class GatewayResult:
    request_id: str
    masked_entity_count: int
    masked_occurrence_count: int
    masked_messages: list[dict[str, str]]
    provider_payload: dict[str, Any]
    provider_response: dict[str, Any]


class FakeProviderTransport:
    """In-memory vendor stub; records every payload it receives."""

    name = "fake-provider"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(copy.deepcopy(payload))
        return {
            "id": "fake-chatcmpl-1",
            "object": "chat.completion",
            "model": payload.get("model", "fake-provider"),
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "已收到脱敏内容，占位符保持原样。",
                    },
                    "finish_reason": "stop",
                }
            ],
        }


class ModelGateway:
    def __init__(
        self,
        service: MaskingService,
        transport: FakeProviderTransport | None = None,
        *,
        detector: Detector | None = None,
        model: str = "fake-provider",
    ) -> None:
        self._service = service
        self._transport = transport or FakeProviderTransport()
        self._detector = detector or Detector()
        self._model = model

    @property
    def transport(self) -> FakeProviderTransport:
        return self._transport

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        request_id: str,
    ) -> GatewayResult:
        masked = self._service.mask(messages, request_id)
        payload = {
            "model": self._model,
            "messages": [dict(message) for message in masked.messages],
            "metadata": {
                "request_id": request_id,
                "masked_entity_count": masked.masked_entity_count,
            },
        }
        self.assert_outbound_safe(payload["messages"])
        LOGGER.info(
            "provider call request id=%s entities=%d masked=%s",
            request_id,
            masked.masked_entity_count,
            masked.mask_enabled,
        )
        response = self._transport.send(payload)
        return GatewayResult(
            request_id=request_id,
            masked_entity_count=masked.masked_entity_count,
            masked_occurrence_count=masked.masked_occurrence_count,
            masked_messages=payload["messages"],
            provider_payload=payload,
            provider_response=response,
        )

    def assert_outbound_safe(self, messages: Sequence[Mapping[str, Any]]) -> None:
        """Defence in depth: the vendor payload must contain zero raw values."""
        hits: list[str] = []
        for message in messages:
            hits.extend(entity.kind for entity in self._detector.scan(message["content"]))
        if hits:
            LOGGER.error(
                "outbound guard blocked provider call kinds=%s hits=%d",
                sorted(set(hits)),
                len(hits),
            )
            raise OutboundLeakError(
                "出站请求仍检出疑似敏感值，已阻断厂商调用"
            )

    @staticmethod
    def payload_as_text(payload: dict[str, Any]) -> str:
        return json.dumps(payload, ensure_ascii=False)
