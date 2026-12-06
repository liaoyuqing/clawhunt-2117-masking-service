"""Mapping storage: opacity, AES-GCM authentication, TTL and single-use delete."""
from __future__ import annotations

import base64
import json
import time
from dataclasses import replace

import pytest

from gw_masking import AESGCMCipher, KeyFormatError, MappingAuthError, MappingNotFound, Settings, build_service
from gw_masking.service import MaskingService

from conftest import EMAIL_A, IDNO_A, PHONE_A

VALUES = (PHONE_A, IDNO_A, EMAIL_A)


def _mask_sample(service: MaskingService, request_id: str):
    messages = [
        {"role": "system", "content": "客服助手"},
        {
            "role": "user",
            "content": f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}",
        }
    ]
    return service.mask(messages, request_id)


def test_redis_value_is_ciphertext_and_decrypts_with_key(
    service: MaskingService, settings: Settings, redis_client
) -> None:
    result = _mask_sample(service, "req-crypto-1")
    raw = redis_client.get("gw:mask:req-crypto-1")
    assert raw is not None
    stored = raw.decode("ascii")
    assert stored.startswith("v1:")
    for value in VALUES:
        assert value not in stored
    assert "entries" not in stored
    cipher = AESGCMCipher.from_secret(settings.mask_key)
    mapping = json.loads(cipher.decrypt(stored, aad="req-crypto-1"))
    assert mapping["request_id"] == "req-crypto-1"
    assert {entry["value"] for entry in mapping["entries"]} == set(VALUES)
    assert result.masked_entity_count == 3


def test_wrong_key_fails_gcm(service: MaskingService, redis_client) -> None:
    _mask_sample(service, "req-wrong-key-1")
    stored = redis_client.get("gw:mask:req-wrong-key-1").decode("ascii")
    wrong = AESGCMCipher.from_secret("hex:" + "00" * 32)
    with pytest.raises(MappingAuthError) as excinfo:
        wrong.decrypt(stored, aad="req-wrong-key-1")
    assert excinfo.value.code == "MAPPING_AUTH_FAILED"


def test_ciphertext_is_bound_to_request_id(service: MaskingService, settings: Settings, redis_client) -> None:
    _mask_sample(service, "req-aad-1")
    stored = redis_client.get("gw:mask:req-aad-1").decode("ascii")
    cipher = AESGCMCipher.from_secret(settings.mask_key)
    with pytest.raises(MappingAuthError):
        cipher.decrypt(stored, aad="req-aad-2")


def test_tampered_ciphertext_is_rejected(service: MaskingService, redis_client) -> None:
    result = _mask_sample(service, "req-tamper-1")
    stored = redis_client.get("gw:mask:req-tamper-1").decode("ascii")
    version, payload = stored.split(":", 1)
    blob = bytearray(base64.b64decode(payload))
    blob[-1] ^= 0x01
    tampered = version + ":" + base64.b64encode(bytes(blob)).decode("ascii")
    redis_client.setex("gw:mask:req-tamper-1", 600, tampered)
    with pytest.raises(MappingAuthError):
        service.restore(result.messages[1]["content"], "req-tamper-1")
    # Authentication failure keeps the record for audit; it is never silently retried.
    assert redis_client.exists("gw:mask:req-tamper-1") == 1
    with pytest.raises(MappingAuthError):
        service.restore(result.messages[1]["content"], "req-tamper-1")


def test_malformed_envelope_is_rejected(service: MaskingService, redis_client) -> None:
    redis_client.setex("gw:mask:req-bad-envelope-1", 600, "not-a-v1-envelope")
    from gw_masking import MappingFormatError

    with pytest.raises(MappingFormatError):
        service.restore("[[PHONE_1]]", "req-bad-envelope-1")


def test_ttl_is_600_seconds(service: MaskingService, redis_client) -> None:
    _mask_sample(service, "req-ttl-1")
    ttl = redis_client.ttl("gw:mask:req-ttl-1")
    assert 0 < ttl <= 600
    assert 590 <= ttl <= 600


def test_restore_deletes_mapping_immediately(service: MaskingService, redis_client) -> None:
    result = _mask_sample(service, "req-delete-1")
    assert redis_client.exists("gw:mask:req-delete-1") == 1
    restored = service.restore(result.messages[1]["content"], "req-delete-1")
    assert restored.text == f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}"
    assert restored.restored_count == 3
    assert redis_client.exists("gw:mask:req-delete-1") == 0
    with pytest.raises(MappingNotFound):
        service.restore(result.messages[1]["content"], "req-delete-1")


def test_expired_mapping_cannot_restore(settings: Settings, redis_client) -> None:
    short = build_service(replace(settings, mapping_ttl=1), redis_client=redis_client)
    result = _mask_sample(short, "req-expired-1")
    time.sleep(1.6)
    with pytest.raises(MappingNotFound):
        short.restore(result.messages[1]["content"], "req-expired-1")


def test_unknown_placeholder_is_rejected_without_consuming_mapping(
    service: MaskingService, redis_client
) -> None:
    from gw_masking import PlaceholderMismatchError

    result = _mask_sample(service, "req-mismatch-1")
    with pytest.raises(PlaceholderMismatchError):
        service.restore("[[PHONE_9]]", "req-mismatch-1")
    assert redis_client.exists("gw:mask:req-mismatch-1") == 1
    assert service.restore(result.messages[1]["content"], "req-mismatch-1").text


def test_key_formats() -> None:
    raw = bytes(range(32))
    b64 = base64.b64encode(raw).decode("ascii")
    assert AESGCMCipher.from_secret("base64:" + b64)
    assert AESGCMCipher.from_secret(b64)
    assert AESGCMCipher.from_secret("hex:" + raw.hex())
    assert AESGCMCipher.from_secret(raw.hex())
    with pytest.raises(KeyFormatError):
        AESGCMCipher.from_secret("base64:" + base64.b64encode(b"short").decode())
    with pytest.raises(KeyFormatError):
        AESGCMCipher.from_secret("hex:zz")
