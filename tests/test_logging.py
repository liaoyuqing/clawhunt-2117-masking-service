"""Log hygiene: no raw value, no placeholder token, no mapping plaintext, even on failure paths."""
from __future__ import annotations

import base64
import logging
from pathlib import Path

import pytest

from gw_masking import MappingAuthError, MaskingService
from gw_masking.logging_redaction import get_logger

from conftest import EMAIL_A, IDNO_A, PHONE_A

VALUES = (PHONE_A, IDNO_A, EMAIL_A)


def test_logs_never_contain_raw_values(
    service: MaskingService, admin, caplog, redis_client
) -> None:
    """AC4 primary assertion: application logs never contain raw PII strings."""
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    messages = [
        {"role": "system", "content": "客服助手"},
        {"role": "user", "content": f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}"},
    ]
    result = service.mask(messages, "log-scan-1")
    service.restore(result.messages[1]["content"], "log-scan-1")

    second = service.mask(messages, "log-scan-2")
    stored = redis_client.get("gw:mask:log-scan-2").decode("ascii")
    version, payload = stored.split(":", 1)
    blob = bytearray(base64.b64decode(payload))
    blob[-1] ^= 0x01
    redis_client.setex(
        "gw:mask:log-scan-2",
        600,
        version + ":" + base64.b64encode(bytes(blob)).decode("ascii"),
    )
    with pytest.raises(MappingAuthError):
        service.restore(second.messages[1]["content"], "log-scan-2")

    service.set_mask_enabled(False, admin, "日志扫描演练：关闭脱敏")
    service.set_mask_enabled(True, admin, "日志扫描演练：恢复脱敏")

    captured = caplog.text
    assert "mask completed" in captured
    assert "mapping deleted after restore" in captured
    assert "mapping authentication failed" in captured
    assert "mask switch changed" in captured
    for value in VALUES:
        assert value not in captured, f"raw value leaked into logs: {value}"
    assert "v1:" not in captured
    assert '"entries"' not in captured


def test_logs_never_contain_placeholder_tokens(service: MaskingService, caplog) -> None:
    """Strengthening: even the masked placeholder form is absent from logs."""
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    result = service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}，邮箱 {EMAIL_A}"}],
        "log-ph-1",
    )
    service.restore(result.messages[-1]["content"], "log-ph-1")
    captured = caplog.text
    for token in ("[[PHONE_1]]", "[[EMAIL_1]]", "[[IDNO_1]]"):
        assert token not in captured, f"placeholder token leaked into logs: {token}"


def test_filter_scrubs_accidental_logging(caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="gw_masking.manual")
    logger = get_logger("gw_masking.manual")
    logger.warning("manual raw value %s and %s token [[PHONE_1]]", PHONE_A, EMAIL_A)
    assert PHONE_A not in caplog.text
    assert EMAIL_A not in caplog.text
    assert "[[PHONE_1]]" not in caplog.text
    assert "[REDACTED:PHONE]" in caplog.text
    assert "[REDACTED:EMAIL]" in caplog.text


def test_audit_file_contains_no_message_text(
    service: MaskingService, admin, audit_path: Path
) -> None:
    service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}，邮箱 {EMAIL_A}"}],
        "log-scan-audit-1",
    )
    service.set_mask_enabled(False, admin, "审计文件泄漏扫描演练")
    text = audit_path.read_text(encoding="utf-8")
    assert PHONE_A not in text
    assert EMAIL_A not in text
    assert "mask_toggle" in text
