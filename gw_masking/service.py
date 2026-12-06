"""MaskingService: the call-time masking contract of the model gateway.

``mask(messages, request_id)``
  * masks every text message regardless of role;
  * allocates ``[[PHONE_n]]``, ``[[IDNO_n]]``, ``[[EMAIL_n]]`` per type by first
    appearance and reuses the same token for a repeated value;
  * appends the fixed placeholder notice to system messages;
  * encrypts the mapping with AES-GCM and stores it for 600 seconds.

``restore(masked_text, request_id)``
  * decrypts the mapping, substitutes placeholders once, then deletes the key.

The switch is read from Redis on every call, so a gateway administrator can
disable masking for incident response without a restart; every change is
audited with actor, time and reason.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from redis import Redis

from .audit import AdminActor, AuditLog, utc_now_iso
from .config import (
    MASK_SWITCH_KEY,
    PLACEHOLDER_NOTICE,
    Settings,
)
from .crypto import AESGCMCipher
from .detectors import PLACEHOLDER_TOKEN_RE, Detector
from .errors import (
    AuditWriteError,
    InvalidRequestError,
    PermissionDeniedError,
    PlaceholderMismatchError,
)
from .logging_redaction import get_logger
from .placeholders import PlaceholderAllocator
from .store import MAPPING_SCHEMA, MappingStore

LOGGER = get_logger("gw_masking.service")

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ACTOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$")
MAX_MESSAGES = 200
MAX_CONTENT_CHARS = 100_000
MAX_TOTAL_CHARS = 500_000
MIN_REASON_CHARS = 3
MAX_REASON_CHARS = 500


class MaskSwitch:
    """Runtime feature switch kept in Redis, defaulting to GW_MASK_ENABLED."""

    def __init__(
        self,
        redis_client: Redis,
        *,
        key: str = MASK_SWITCH_KEY,
        default_enabled: bool = True,
    ) -> None:
        self._redis = redis_client
        self._key = key
        self._default = default_enabled

    def is_enabled(self) -> bool:
        raw = self._redis.get(self._key)
        if raw is None:
            return self._default
        if isinstance(raw, bytes):
            raw = raw.decode("ascii", errors="replace")
        return raw.strip().lower() not in {"0", "false", "off", "no"}

    def set_enabled(self, enabled: bool) -> None:
        self._redis.set(self._key, "1" if enabled else "0")


@dataclass(frozen=True)
class MaskResult:
    request_id: str
    messages: list[dict[str, str]]
    masked_entity_count: int
    distinct_entity_count: int
    mask_enabled: bool
    ttl_seconds: int

    def headers(self) -> dict[str, str]:
        """Headers the gateway backfills onto the provider call.

        ``x_gw.masked_entity_count`` is the hit count (one hit per masked
        occurrence), matching the order contract; ``x_gw.distinct_entity_count``
        is the number of distinct placeholders allocated for this request.
        """
        return {
            "x_gw.masked_entity_count": str(self.masked_entity_count),
            "x_gw.distinct_entity_count": str(self.distinct_entity_count),
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "mask_enabled": self.mask_enabled,
            "masked_entity_count": self.masked_entity_count,
            "distinct_entity_count": self.distinct_entity_count,
            "ttl_seconds": self.ttl_seconds,
            "messages": [dict(message) for message in self.messages],
        }


@dataclass(frozen=True)
class RestoreResult:
    request_id: str
    text: str
    restored_count: int


def _validate_request_id(request_id: str) -> None:
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise InvalidRequestError(
            "request_id 必须是 1..128 位字母数字或 . _ : -，且以字母数字开头"
        )


def _normalise_messages(
    messages: Sequence[Mapping[str, Any]] | None,
) -> list[dict[str, str]]:
    if messages is None or not isinstance(messages, Sequence) or isinstance(messages, (str, bytes)):
        raise InvalidRequestError("messages 必须是消息对象数组")
    if not messages:
        raise InvalidRequestError("messages 不能为空")
    if len(messages) > MAX_MESSAGES:
        raise InvalidRequestError(f"messages 超过上限 {MAX_MESSAGES} 条")
    normalised: list[dict[str, str]] = []
    total_chars = 0
    for index, item in enumerate(messages):
        if not isinstance(item, Mapping):
            raise InvalidRequestError(f"messages[{index}] 必须是对象")
        role = item.get("role")
        content = item.get("content")
        if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
            raise InvalidRequestError(f"messages[{index}].role 不合法")
        if not isinstance(content, str):
            raise InvalidRequestError(f"messages[{index}].content 必须是字符串")
        if len(content) > MAX_CONTENT_CHARS:
            raise InvalidRequestError(f"messages[{index}].content 超过 {MAX_CONTENT_CHARS} 字符")
        total_chars += len(content)
        normalised.append({"role": role, "content": content})
    if total_chars > MAX_TOTAL_CHARS:
        raise InvalidRequestError(f"messages 总长度超过 {MAX_TOTAL_CHARS} 字符")
    return normalised


def _with_notice(content: str, notice: str) -> str:
    if not content:
        return notice
    if content.rstrip().endswith(notice):
        return content
    return content.rstrip("\n") + "\n\n" + notice


class MaskingService:
    def __init__(
        self,
        store: MappingStore,
        switch: MaskSwitch,
        audit: AuditLog,
        *,
        detector: Detector | None = None,
        notice: str = PLACEHOLDER_NOTICE,
    ) -> None:
        self._store = store
        self._switch = switch
        self._audit = audit
        self._detector = detector or Detector()
        self._notice = notice

    @property
    def ttl_seconds(self) -> int:
        return self._store.ttl_seconds

    def is_mask_enabled(self) -> bool:
        return self._switch.is_enabled()

    def mask(
        self,
        messages: Sequence[Mapping[str, Any]],
        request_id: str,
    ) -> MaskResult:
        _validate_request_id(request_id)
        normalised = _normalise_messages(messages)
        if not self._switch.is_enabled():
            LOGGER.warning(
                "masking disabled by switch request id=%s messages=%d",
                request_id,
                len(normalised),
            )
            return MaskResult(
                request_id=request_id,
                messages=[dict(message) for message in normalised],
                masked_entity_count=0,
                distinct_entity_count=0,
                mask_enabled=False,
                ttl_seconds=0,
            )
        allocator = PlaceholderAllocator()
        rendered: list[dict[str, str]] = []
        occurrences = 0
        for message in normalised:
            text = message["content"]
            entities = self._detector.scan(text)
            if entities:
                parts: list[str] = []
                cursor = 0
                for entity in entities:
                    parts.append(text[cursor:entity.start])
                    parts.append(allocator.allocate(entity.kind, entity.value))
                    cursor = entity.end
                    occurrences += 1
                parts.append(text[cursor:])
                text = "".join(parts)
            rendered.append({"role": message["role"], "content": text})
        has_system = any(message["role"] == "system" for message in rendered)
        for message in rendered:
            if message["role"] == "system":
                message["content"] = _with_notice(message["content"], self._notice)
        if not has_system:
            rendered.insert(0, {"role": "system", "content": self._notice})
        entries = allocator.entries
        stored_ttl = 0
        if entries:
            mapping = {
                "schema": MAPPING_SCHEMA,
                "request_id": request_id,
                "created_at": utc_now_iso(),
                "ttl": self._store.ttl_seconds,
                "entries": entries,
            }
            self._store.save(request_id, mapping)
            stored_ttl = self._store.ttl_seconds
        LOGGER.info(
            "mask completed request id=%s messages=%d entities=%d occurrences=%d",
            request_id,
            len(rendered),
            len(entries),
            occurrences,
        )
        return MaskResult(
            request_id=request_id,
            messages=rendered,
            masked_entity_count=occurrences,
            distinct_entity_count=len(entries),
            mask_enabled=True,
            ttl_seconds=stored_ttl,
        )

    def restore(self, masked_text: str, request_id: str) -> RestoreResult:
        _validate_request_id(request_id)
        if not isinstance(masked_text, str):
            raise InvalidRequestError("masked_text 必须是字符串")
        with self._store.consume(request_id) as mapping:
            reverse: dict[str, str] = {}
            for entry in mapping.get("entries", []):
                placeholder = entry.get("placeholder")
                value = entry.get("value")
                if isinstance(placeholder, str) and isinstance(value, str):
                    reverse[placeholder] = value
            tokens = {match.group(0) for match in PLACEHOLDER_TOKEN_RE.finditer(masked_text)}
            missing = tokens.difference(reverse)
            if missing:
                raise PlaceholderMismatchError(
                    f"文本包含 {len(missing)} 个不属于该请求的占位符，已拒绝还原",
                )
            restored_count = 0

            def replace(match: re.Match[str]) -> str:
                nonlocal restored_count
                restored_count += 1
                return reverse[match.group(0)]

            text = PLACEHOLDER_TOKEN_RE.sub(replace, masked_text)
        LOGGER.info(
            "restore completed request id=%s placeholders=%d",
            request_id,
            restored_count,
        )
        return RestoreResult(request_id=request_id, text=text, restored_count=restored_count)

    def set_mask_enabled(
        self,
        enabled: bool,
        actor: AdminActor,
        reason: str,
        *,
        request_id: str | None = None,
    ) -> bool:
        if not isinstance(actor, AdminActor) or not ACTOR_ID_RE.fullmatch(actor.actor_id or ""):
            raise InvalidRequestError("actor 信息不完整")
        if not actor.is_gateway_admin:
            LOGGER.warning(
                "mask toggle denied actor=%s reason=missing_gateway_admin",
                actor.actor_id,
            )
            try:
                self._audit.record(
                    "mask_toggle_denied",
                    {
                        "actor_id": actor.actor_id,
                        "actor_role": sorted(actor.roles),
                        "enabled": enabled,
                        "reason": "missing_gateway_admin",
                        "request_id": request_id,
                    },
                )
            except AuditWriteError:
                pass
            raise PermissionDeniedError("只有网关管理员可以切换 mask_enabled")
        if not isinstance(reason, str) or not MIN_REASON_CHARS <= len(reason.strip()) <= MAX_REASON_CHARS:
            raise InvalidRequestError(
                f"reason 必须是 {MIN_REASON_CHARS}..{MAX_REASON_CHARS} 字符"
            )
        previous = self._switch.is_enabled()
        changed = previous != bool(enabled)
        # Fail closed: the audit record is written before the switch moves; if the
        # audit cannot be persisted the toggle is refused and the state stays put.
        self._audit.record(
            "mask_toggle",
            {
                "actor_id": actor.actor_id,
                "actor_role": sorted(actor.roles),
                "actor_source": actor.source,
                "enabled": bool(enabled),
                "previous": previous,
                "changed": changed,
                "reason": reason.strip(),
                "request_id": request_id,
            },
        )
        if changed:
            self._switch.set_enabled(bool(enabled))
        LOGGER.warning(
            "mask switch changed actor=%s enabled=%s changed=%s",
            actor.actor_id,
            bool(enabled),
            changed,
        )
        return bool(enabled)


def build_service(
    settings: Settings,
    *,
    redis_client: Redis | None = None,
    detector: Detector | None = None,
) -> MaskingService:
    """Wire a service from settings; callers may inject a ready Redis client."""
    client = redis_client or Redis.from_url(settings.redis_url)
    cipher = AESGCMCipher.from_secret(settings.mask_key)
    store = MappingStore(client, cipher, ttl_seconds=settings.mapping_ttl)
    switch = MaskSwitch(
        client,
        key=MASK_SWITCH_KEY,
        default_enabled=settings.mask_enabled_default,
    )
    audit = AuditLog(
        settings.audit_path,
        client,
        list_key=settings.audit_list_key,
        max_entries=settings.audit_max_entries,
    )
    return MaskingService(store, switch, audit, detector=detector)
