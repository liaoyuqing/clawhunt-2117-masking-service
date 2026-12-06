"""Placeholder allocation: repeat reuse, per-type numbering, first-appearance order."""
from __future__ import annotations

from gw_masking import MaskingService

from conftest import EMAIL_A, EMAIL_B, IDNO_A, PHONE_A, PHONE_B


def test_same_phone_three_times_single_placeholder(service: MaskingService) -> None:
    messages = [
        {
            "role": "user",
            "content": f"请回拨 {PHONE_A}，备用 {PHONE_A}，再次确认 {PHONE_A}。",
        }
    ]
    result = service.mask(messages, "req-repeat-1")
    content = result.messages[-1]["content"]
    assert content.count("[[PHONE_1]]") == 3
    assert "[[PHONE_2]]" not in content
    assert PHONE_A not in content
    assert result.masked_entity_count == 1
    assert result.masked_occurrence_count == 3


def test_numbering_is_per_type_and_follows_first_appearance(service: MaskingService) -> None:
    messages = [
        {"role": "user", "content": f"甲 {PHONE_A} / {EMAIL_A}"},
        {"role": "assistant", "content": f"乙 {PHONE_B} / {EMAIL_B} / 甲 {PHONE_A}"},
    ]
    result = service.mask(messages, "req-order-1")
    body = [message["content"] for message in result.messages if message["role"] != "system"]
    first, second = body[0], body[1]
    assert first == "甲 [[PHONE_1]] / [[EMAIL_1]]"
    assert second == "乙 [[PHONE_2]] / [[EMAIL_2]] / 甲 [[PHONE_1]]"
    assert result.masked_entity_count == 4
    assert result.masked_occurrence_count == 5


def test_repeated_same_value_in_different_roles_reuses_token(service: MaskingService) -> None:
    messages = [
        {"role": "system", "content": f"紧急联系人 {PHONE_A}"},
        {"role": "user", "content": f"我的号码 {PHONE_A}"},
        {"role": "assistant", "content": f"已记录 {PHONE_A}"},
    ]
    result = service.mask(messages, "req-roles-1")
    contents = [message["content"] for message in result.messages]
    assert all("[[PHONE_1]]" in content for content in contents)
    assert all(PHONE_A not in content for content in contents)
    assert result.masked_entity_count == 1
    assert result.masked_occurrence_count == 3


def test_mixed_types_in_one_text(service: MaskingService) -> None:
    text = f"手机 {PHONE_A}，邮箱 {EMAIL_A}，证件 {IDNO_A}"
    result = service.mask([{"role": "user", "content": text}], "req-mixed-1")
    assert result.messages[-1]["content"] == (
        "手机 [[PHONE_1]]，邮箱 [[EMAIL_1]]，证件 [[IDNO_1]]"
    )
    assert result.masked_entity_count == 3
    assert result.masked_occurrence_count == 3


def test_invalid_lookalikes_are_not_masked(service: MaskingService, redis_client) -> None:
    text = "10 位 1380000111，错校验 110105194912310021，无 TLD user@localhost"
    result = service.mask([{"role": "user", "content": text}], "req-lookalike-1")
    assert result.messages[-1]["content"] == text
    assert result.masked_entity_count == 0
    assert result.masked_occurrence_count == 0
    assert result.ttl_seconds == 0
    assert redis_client.exists("gw:mask:req-lookalike-1") == 0
