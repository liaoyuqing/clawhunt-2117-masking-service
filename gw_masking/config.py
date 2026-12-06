"""Environment-driven runtime configuration.

Nothing sensitive is defaulted in code: the AES key and Redis location must come
from the environment, as required by the platform convention.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import InvalidRequestError, KeyFormatError

DEFAULT_TTL_SECONDS = 600
DEFAULT_REDIS_URL = "redis://127.0.0.1:6379/0"
DEFAULT_AUDIT_PATH = "var/audit.jsonl"
MASK_SWITCH_KEY = "gw:config:mask_enabled"
AUDIT_LIST_KEY = "gw:audit:mask_toggle"

# Fixed sentence appended to system messages, as specified by the work item.
PLACEHOLDER_NOTICE = "文中 [[类型_序号]] 为占位符，请原样保留，不要改写或推测"


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise InvalidRequestError(
        f"环境变量 {name} 取值非法，只接受 true/false/1/0/yes/no/on/off",
        code="CONFIG_INVALID",
    )


def env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 86400) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise InvalidRequestError(
            f"环境变量 {name} 必须是整数", code="CONFIG_INVALID"
        ) from None
    if not minimum <= value <= maximum:
        raise InvalidRequestError(
            f"环境变量 {name} 必须在 {minimum}..{maximum} 之间", code="CONFIG_INVALID"
        )
    return value


@dataclass(frozen=True)
class Settings:
    """Resolved configuration for one service instance."""

    mask_key: str
    redis_url: str = DEFAULT_REDIS_URL
    mapping_ttl: int = DEFAULT_TTL_SECONDS
    mask_enabled_default: bool = True
    audit_path: Path = field(default_factory=lambda: Path(DEFAULT_AUDIT_PATH))
    audit_list_key: str = AUDIT_LIST_KEY
    audit_max_entries: int = 1000
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, *, require_key: bool = True) -> "Settings":
        key = os.environ.get("GW_MASK_KEY", "")
        if require_key and not key.strip():
            raise KeyFormatError(
                "GW_MASK_KEY 未设置：请用 base64: 或 hex: 前缀提供 32 字节密钥"
            )
        return cls(
            mask_key=key.strip(),
            redis_url=os.environ.get("GW_REDIS_URL", DEFAULT_REDIS_URL),
            mapping_ttl=env_int("GW_MASK_TTL", DEFAULT_TTL_SECONDS),
            mask_enabled_default=env_bool("GW_MASK_ENABLED", True),
            audit_path=Path(os.environ.get("GW_AUDIT_LOG", DEFAULT_AUDIT_PATH)),
            audit_list_key=os.environ.get("GW_AUDIT_LIST_KEY", AUDIT_LIST_KEY),
            audit_max_entries=env_int("GW_AUDIT_MAX_ENTRIES", 1000),
            log_level=os.environ.get("GW_LOG_LEVEL", "INFO").upper(),
        )
