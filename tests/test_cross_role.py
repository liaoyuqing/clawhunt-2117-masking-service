"""Masking covers every role and the notice lands on system messages."""
from __future__ import annotations

from gw_masking import MaskingService

from conftest import EMAIL_A, IDNO_A, PHONE_A, PLACEHOLDER_NOTICE


def test_all_roles_are_masked(service: MaskingService) -> None:
    messages = [
        {"role": "system", "content": f"系统提示：紧急联系人 {PHONE_A}"},
        {"role": "user", "content": f"用户文本：{EMAIL_A}"},
        {"role": "assistant", "content": f"助手文本：{IDNO_A}"},
        {"role": "tool", "content": f"工具结果：{PHONE_A}"},
    ]
    result = service.mask(messages, "req-cross-role-1")
    joined = "\n".join(message["content"] for message in result.messages)
    for value in (PHONE_A, EMAIL_A, IDNO_A):
        assert value not in joined
    assert "[[PHONE_1]]" in result.messages[0]["content"]
    assert "[[EMAIL_1]]" in result.messages[1]["content"]
    assert "[[IDNO_1]]" in result.messages[2]["content"]
    assert "[[PHONE_1]]" in result.messages[3]["content"]
    assert result.masked_entity_count == 4
    assert result.distinct_entity_count == 3


def test_notice_appended_to_each_system_message(service: MaskingService) -> None:
    messages = [
        {"role": "system", "content": "第一条系统消息"},
        {"role": "user", "content": f"号码 {PHONE_A}"},
        {"role": "system", "content": "第二条系统消息"},
    ]
    result = service.mask(messages, "req-notice-1")
    assert result.messages[0]["content"].endswith(PLACEHOLDER_NOTICE)
    assert result.messages[2]["content"].endswith(PLACEHOLDER_NOTICE)
    assert "第一条系统消息" in result.messages[0]["content"]
    assert "第二条系统消息" in result.messages[2]["content"]
    assert PLACEHOLDER_NOTICE not in result.messages[1]["content"]


def test_missing_system_message_gets_one_with_notice(service: MaskingService) -> None:
    result = service.mask(
        [{"role": "user", "content": f"号码 {PHONE_A}"}],
        "req-notice-2",
    )
    assert result.messages[0] == {"role": "system", "content": PLACEHOLDER_NOTICE}
    assert result.messages[1]["role"] == "user"
    assert "[[PHONE_1]]" in result.messages[1]["content"]


def test_notice_text_is_exact(service: MaskingService) -> None:
    result = service.mask(
        [{"role": "system", "content": "规则"}, {"role": "user", "content": "你好"}],
        "req-notice-3",
    )
    assert result.messages[0]["content"] == "规则\n\n" + PLACEHOLDER_NOTICE
    assert result.masked_entity_count == 0
