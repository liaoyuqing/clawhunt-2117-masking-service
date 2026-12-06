"""A second pass must never rewrite an existing placeholder."""
from __future__ import annotations

from gw_masking import MaskingService

from conftest import PHONE_A


def test_placeholders_survive_a_second_pass(service: MaskingService) -> None:
    source = [{"role": "user", "content": f"电话 {PHONE_A}"}]
    first = service.mask(source, "req-double-1")
    masked_text = first.messages[-1]["content"]
    second = service.mask(
        [{"role": "user", "content": masked_text}],
        "req-double-1",
    )
    assert second.messages[-1]["content"].count("[[PHONE_1]]") == 1
    assert "[[" in second.messages[-1]["content"]
    assert second.masked_entity_count == 0
    assert second.distinct_entity_count == 0


def test_placeholder_and_raw_value_in_one_text(service: MaskingService) -> None:
    text = "旧占位 [[PHONE_7]]，新号码 " + PHONE_A
    result = service.mask([{"role": "user", "content": text}], "req-double-2")
    content = result.messages[1]["content"] if result.messages[0]["role"] == "system" else result.messages[0]["content"]
    assert "[[PHONE_7]]" in content
    assert "[[PHONE_1]]" in content
    assert PHONE_A not in content
    assert result.masked_entity_count == 1
