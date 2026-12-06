"""Failure paths must not leak raw values through exceptions or tracebacks."""
from __future__ import annotations

import base64
import logging
import traceback

import pytest

from gw_masking import MappingAuthError, MappingNotFound, MaskingService, PlaceholderMismatchError

from conftest import EMAIL_A, IDNO_A, PHONE_A

VALUES = (PHONE_A, IDNO_A, EMAIL_A)
REQUEST_ID = "exc-path-1"


def _masked(service: MaskingService, request_id: str = REQUEST_ID):
    return service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}，证件 {IDNO_A}，邮箱 {EMAIL_A}"}],
        request_id,
    )


def _assert_clean(exc: BaseException, trace: str, logs: str) -> None:
    for value in VALUES:
        assert value not in str(exc)
        assert value not in repr(exc)
        assert value not in " ".join(str(arg) for arg in exc.args)
        assert value not in trace
        assert value not in logs


def test_unknown_placeholder_failure_has_no_raw_values(service: MaskingService, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    masked = _masked(service)
    try:
        service.restore(masked.messages[-1]["content"] + " [[PHONE_9]]", REQUEST_ID)
    except PlaceholderMismatchError as exc:
        trace = traceback.format_exc()
        assert exc.code == "PLACEHOLDER_MISMATCH"
        assert "[[PHONE_9]]" not in str(exc)
        _assert_clean(exc, trace, caplog.text)
    else:
        raise AssertionError("expected PlaceholderMismatchError")


def test_gcm_tamper_failure_has_no_raw_values(service: MaskingService, caplog, redis_client) -> None:
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    _masked(service)
    stored = redis_client.get("gw:mask:" + REQUEST_ID).decode("ascii")
    version, payload = stored.split(":", 1)
    blob = bytearray(base64.b64decode(payload))
    blob[-1] ^= 0x01
    redis_client.setex("gw:mask:" + REQUEST_ID, 600, version + ":" + base64.b64encode(bytes(blob)).decode("ascii"))
    try:
        service.restore("[[PHONE_1]]", REQUEST_ID)
    except MappingAuthError as exc:
        trace = traceback.format_exc()
        assert exc.code == "MAPPING_AUTH_FAILED"
        _assert_clean(exc, trace, caplog.text)
    else:
        raise AssertionError("expected MappingAuthError")


def test_missing_mapping_failure_has_no_raw_values(service: MaskingService, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="gw_masking")
    try:
        service.restore("[[PHONE_1]]", "exc-missing-1")
    except MappingNotFound as exc:
        trace = traceback.format_exc()
        assert exc.code == "MAPPING_NOT_FOUND"
        _assert_clean(exc, trace, caplog.text)
    else:
        raise AssertionError("expected MappingNotFound")
