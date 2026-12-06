"""Request/response models for the demo API."""
from __future__ import annotations

from pydantic import BaseModel, Field

REQUEST_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
ROLE_PATTERN = r"^[a-z][a-z0-9_-]{0,31}$"


class ChatMessage(BaseModel):
    role: str = Field(min_length=1, max_length=32, pattern=ROLE_PATTERN)
    content: str = Field(max_length=100_000)


class MaskRequest(BaseModel):
    request_id: str = Field(min_length=1, max_length=128, pattern=REQUEST_ID_PATTERN)
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)


class MaskResponse(BaseModel):
    request_id: str
    mask_enabled: bool
    masked_entity_count: int
    masked_occurrence_count: int
    ttl_seconds: int
    messages: list[ChatMessage]


class UnmaskRequest(BaseModel):
    request_id: str = Field(min_length=1, max_length=128, pattern=REQUEST_ID_PATTERN)
    masked_text: str = Field(max_length=100_000)


class UnmaskResponse(BaseModel):
    request_id: str
    text: str
    restored_count: int


class ToggleRequest(BaseModel):
    enabled: bool
    actor_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$")
    actor_role: str = Field(default="gateway_admin", min_length=1, max_length=64)
    reason: str = Field(min_length=3, max_length=500)


class ToggleResponse(BaseModel):
    mask_enabled: bool
    actor_id: str
    reason: str


class ConfigResponse(BaseModel):
    mask_enabled: bool
    ttl_seconds: int
    placeholder_notice: str


class RelayRequest(BaseModel):
    request_id: str = Field(min_length=1, max_length=128, pattern=REQUEST_ID_PATTERN)
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)


class RelayResponse(BaseModel):
    request_id: str
    masked_entity_count: int
    masked_occurrence_count: int
    messages: list[ChatMessage]
    provider_payload: dict
    provider_response: dict
