"""Logging helpers that keep raw values and placeholder tokens out of logs.

Two layers:
1. application code logs counts, request ids and outcomes only;
2. every ``gw_masking`` logger carries a filter that rewrites both raw PII and
   ``[[KIND_n]]`` placeholders that slipped into a formatted message into
   ``[REDACTED:<type>]`` before the record reaches any handler (console,
   pytest caplog, aggregator).
"""
from __future__ import annotations

import logging
from typing import Set

from .detectors import PLACEHOLDER_TOKEN_RE, Detector

PACKAGE_LOGGER = "gw_masking"
_MANAGED: Set[str] = set()
_DETECTOR = Detector()


class RedactionFilter(logging.Filter):
    """Scrub raw PII and placeholder tokens from ``record.msg``."""

    def __init__(self, detector: Detector | None = None) -> None:
        super().__init__(name="gw_masking_redaction")
        self._detector = detector or _DETECTOR

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # never let logging break the request path
            return True
        cleaned = self._detector.redact(message)
        cleaned = PLACEHOLDER_TOKEN_RE.sub(
            lambda match: f"[REDACTED:{match.group(1)}]", cleaned
        )
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


def get_logger(name: str = PACKAGE_LOGGER) -> logging.Logger:
    """Return a library logger with the redaction filter attached once."""
    logger = logging.getLogger(name)
    if name not in _MANAGED:
        logger.addFilter(RedactionFilter())
        _MANAGED.add(name)
    return logger


def install_logging(level: str = "INFO", *, stream=None) -> logging.Logger:
    """Configure the package logger for a service process (idempotent)."""
    package = logging.getLogger(PACKAGE_LOGGER)
    package.setLevel(level.upper())
    package.propagate = True
    if not any(isinstance(f, RedactionFilter) for f in package.filters):
        package.addFilter(RedactionFilter())
    if not any(getattr(h, "_gw_masking_handler", False) for h in package.handlers):
        handler = logging.StreamHandler(stream)
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        handler.addFilter(RedactionFilter())
        handler._gw_masking_handler = True  # type: ignore[attr-defined]
        package.addHandler(handler)
    return package
