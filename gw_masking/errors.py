"""Exception hierarchy for the masking gateway.

Every message is safe to log: it carries no message text, detected value,
mapping plaintext or ciphertext. Callers map ``code`` to an API error body.
"""
from __future__ import annotations


class MaskingError(Exception):
    """Base class for all masking errors.

    Instances carry a stable machine-readable ``code`` plus a fixed human
    description. Callers must never pass message text, detected values, mapping
    entries or ciphertext here: every message and therefore every traceback is
    safe to log and safe to return to API clients.
    """

    code = "MASKING_ERROR"
    default_message = "masking request failed"

    def __init__(self, message: str | None = None, *, code: str | None = None) -> None:
        message = message or self.default_message
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


class InvalidRequestError(MaskingError, ValueError):
    """The caller sent a malformed request (bad id, empty messages, bad role)."""

    code = "INVALID_REQUEST"


class KeyFormatError(MaskingError):
    """GW_MASK_KEY is missing or cannot be decoded to 32 bytes."""

    code = "KEY_FORMAT_INVALID"


class MappingNotFound(MaskingError):
    """No live mapping exists for the request id (never written, expired, consumed)."""

    code = "MAPPING_NOT_FOUND"


class MappingAuthError(MaskingError):
    """AES-GCM authentication failed: wrong key or tampered ciphertext."""

    code = "MAPPING_AUTH_FAILED"


class MappingFormatError(MaskingError):
    """Stored ciphertext envelope is malformed (bad version tag or base64)."""

    code = "MAPPING_FORMAT_INVALID"


class MappingBusyError(MaskingError):
    """Another restorer holds the request-id lock; retry shortly."""

    code = "MAPPING_BUSY"


class PlaceholderMismatchError(MaskingError):
    """The text contains a placeholder that is not part of this request mapping."""

    code = "PLACEHOLDER_MISMATCH"


class PermissionDeniedError(MaskingError):
    """The actor lacks the gateway_admin role required for switch changes."""

    code = "PERMISSION_DENIED"


class OutboundLeakError(MaskingError):
    """The outbound guard still detects raw PII and blocks the provider call."""

    code = "OUTBOUND_LEAK_DETECTED"


class AuditWriteError(MaskingError):
    """The audit record could not be persisted, so the change was refused."""

    code = "AUDIT_WRITE_FAILED"
