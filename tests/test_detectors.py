"""Recogniser rules are frozen here: valid shapes, invalid look-alikes, protection."""
from __future__ import annotations

from gw_masking.detectors import Detector, is_valid_email, is_valid_idno, is_valid_phone

from conftest import EMAIL_A, IDNO_A, PHONE_A


def test_phone_valid_shapes(detector: Detector) -> None:
    assert is_valid_phone(PHONE_A)
    assert [entity.value for entity in detector.scan("联系 13800001111。")] == [PHONE_A]
    entities = detector.scan("+86 13800001111")
    assert len(entities) == 1
    assert entities[0].value == "13800001111"
    assert entities[0].end - entities[0].start == len("+86 13800001111")


def test_phone_lookalikes_untouched(detector: Detector) -> None:
    for text in ["1380000111", "12800001111", "1380000111123", "手机号是 138-0000-1111"]:
        assert detector.scan(text) == [], text


def test_idno_valid_checksum_and_x(detector: Detector) -> None:
    assert is_valid_idno(IDNO_A)
    assert is_valid_idno("11010519491231002x")
    assert [entity.kind for entity in detector.scan(IDNO_A)] == ["IDNO"]


def test_idno_lookalikes_untouched(detector: Detector) -> None:
    invalid = [
        "110105194912310021",  # wrong mod-11-2 check character
        "110105194913320021",  # impossible birth date (month 13)
        "11010520991231002X",  # future birth date
        "123456789012345678",  # fails both date and checksum
    ]
    for text in invalid:
        assert is_valid_idno(text) is False, text
        assert detector.scan(text) == [], text


def test_email_valid_and_conservative(detector: Detector) -> None:
    assert is_valid_email(EMAIL_A)
    assert [entity.value for entity in detector.scan(EMAIL_A)] == [EMAIL_A]
    for text in ["user@localhost", "user@example.c", ".user@example.com", "a..b@example.com"]:
        assert detector.scan(text) == [], text


def test_placeholder_is_protected_span(detector: Detector) -> None:
    entities = detector.scan("[[PHONE_1]] 13800001111")
    assert len(entities) == 1
    assert entities[0].value == PHONE_A
    assert entities[0].start == len("[[PHONE_1]] ")


def test_id_number_is_not_partially_masked_as_phone(detector: Detector) -> None:
    text = "证件 " + IDNO_A + " 手机 " + PHONE_A
    entities = detector.scan(text)
    assert [entity.kind for entity in entities] == ["IDNO", "PHONE"]


def test_redact_keeps_type_only(detector: Detector) -> None:
    cleaned = detector.redact(f"{PHONE_A} / {IDNO_A} / {EMAIL_A}")
    assert cleaned == "[REDACTED:PHONE] / [REDACTED:IDNO] / [REDACTED:EMAIL]"
