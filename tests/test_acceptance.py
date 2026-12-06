"""Acceptance checks, one block per requirement clause of the ticket."""
from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from gw_masking import FakeProviderTransport, MaskingService, ModelGateway, PermissionDeniedError

from conftest import EMAIL_A, EMAIL_B, IDNO_A, PHONE_A, PHONE_B, PLACEHOLDER_NOTICE


def test_ac1_placeholders_reuse_and_number_per_kind(service: MaskingService) -> None:
    messages = [
        {"role": "system", "content": f"客户 {PHONE_A} 与 {EMAIL_A}"},
        {"role": "user", "content": f"再打 {PHONE_A}，新号 {PHONE_B}，邮箱 {EMAIL_B}"},
        {"role": "assistant", "content": f"证件 {IDNO_A}"},
    ]
    result = service.mask(messages, "ac1-1")
    joined = "\n".join(message["content"] for message in result.messages)
    assert "[[PHONE_1]]" in joined
    assert "[[PHONE_2]]" in joined
    assert "[[EMAIL_1]]" in joined
    assert "[[EMAIL_2]]" in joined
    assert "[[IDNO_1]]" in joined
    assert joined.count("[[PHONE_1]]") == 2
    assert result.masked_entity_count == 6
    assert result.distinct_entity_count == 5
    assert result.messages[0]["content"].endswith(PLACEHOLDER_NOTICE)


def test_ac2_illegal_lookalikes_are_left_alone(service: MaskingService) -> None:
    text = (
        "10位数字 1234567890；11位非法 1380000111；",
        "身份证校验和不符 110105194912310021；邮箱 user@@example.com",
    )
    payload = "".join(text)
    result = service.mask([{"role": "user", "content": payload}], "ac2-1")
    assert result.masked_entity_count == 0
    assert result.messages[-1]["content"] == payload


def test_ac3_mapping_is_encrypted_and_single_use(
    service: MaskingService, admin, redis_client
) -> None:
    masked = service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}"}],
        "ac3-1",
    ).messages[-1]["content"]
    stored = redis_client.get("gw:mask:ac3-1").decode("ascii")
    assert stored.startswith("v1:")
    assert PHONE_A not in stored
    assert 0 < redis_client.ttl("gw:mask:ac3-1") <= 600
    assert service.restore(masked, "ac3-1").text == f"手机 {PHONE_A}"
    assert redis_client.exists("gw:mask:ac3-1") == 0


def test_ac4_logs_and_audit_carry_no_pii(
    service: MaskingService, admin, caplog, audit_path: Path
) -> None:
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    masked = service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}，邮箱 {EMAIL_A}"}],
        "ac4-1",
    ).messages[-1]["content"]
    service.restore(masked, "ac4-1")
    service.set_mask_enabled(False, admin, "验收演练：关闭脱敏")
    service.set_mask_enabled(True, admin, "验收演练：恢复脱敏")
    for text in (caplog.text, audit_path.read_text(encoding="utf-8")):
        assert PHONE_A not in text
        assert EMAIL_A not in text


def test_ac5_provider_only_sees_placeholders(service: MaskingService) -> None:
    transport = FakeProviderTransport()
    gateway = ModelGateway(service, transport)
    result = gateway.complete(
        [{"role": "system", "content": "客服"}, {"role": "user", "content": f"手机 {PHONE_A} 邮箱 {EMAIL_A}"}],
        "ac5-1",
    )
    sent = json.dumps(transport.calls, ensure_ascii=False)
    assert PHONE_A not in sent
    assert EMAIL_A not in sent
    assert "[[PHONE_1]]" in sent
    assert result.masked_entity_count == 2
    assert result.distinct_entity_count == 2


def test_ac6_switch_off_is_admin_only_audited_and_honest(
    service: MaskingService, admin, viewer, audit_path: Path
) -> None:
    with pytest.raises(PermissionDeniedError):
        service.set_mask_enabled(False, viewer, "非管理员尝试关闭")
    service.set_mask_enabled(False, admin, "验收演练：临时关闭脱敏")
    result = service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}"}],
        "ac6-1",
    )
    assert result.masked_entity_count == 0
    assert result.messages == [{"role": "user", "content": f"手机 {PHONE_A}"}]
    audit = audit_path.read_text(encoding="utf-8")
    assert "mask_toggle" in audit
    assert "gw-admin-01" in audit
    assert "验收演练：临时关闭脱敏" in audit
