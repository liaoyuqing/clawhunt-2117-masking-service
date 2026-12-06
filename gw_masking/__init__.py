"""Call-time PII masking with a request-scoped AES-GCM mapping table."""
from __future__ import annotations

from .audit import AdminActor, AuditLog
from .config import PLACEHOLDER_NOTICE, Settings
from .crypto import AESGCMCipher, parse_key
from .detectors import Detector, Entity, is_valid_email, is_valid_idno, is_valid_phone
from .errors import (
    AuditWriteError,
    InvalidRequestError,
    KeyFormatError,
    MappingAuthError,
    MappingBusyError,
    MappingFormatError,
    MappingNotFound,
    MaskingError,
    OutboundLeakError,
    PermissionDeniedError,
    PlaceholderMismatchError,
)
from .gateway import FakeProviderTransport, GatewayResult, HttpProviderTransport, ModelGateway
from .service import MaskResult, MaskSwitch, MaskingService, RestoreResult, build_service

__version__ = "1.0.0"

__all__ = [
    "AdminActor",
    "AESGCMCipher",
    "AuditLog",
    "AuditWriteError",
    "Detector",
    "Entity",
    "FakeProviderTransport",
    "GatewayResult",
    "HttpProviderTransport",
    "InvalidRequestError",
    "KeyFormatError",
    "MaskResult",
    "MaskSwitch",
    "MaskingError",
    "MaskingService",
    "MappingAuthError",
    "MappingBusyError",
    "MappingFormatError",
    "MappingNotFound",
    "ModelGateway",
    "OutboundLeakError",
    "PLACEHOLDER_NOTICE",
    "PermissionDeniedError",
    "PlaceholderMismatchError",
    "RestoreResult",
    "Settings",
    "build_service",
    "is_valid_email",
    "is_valid_idno",
    "is_valid_phone",
    "parse_key",
]
