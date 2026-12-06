"""Redis storage for the encrypted, request-scoped placeholder mapping.

Contract:
* key ``gw:mask:{request_id}``, value ``v1:<base64 nonce+ciphertext>``;
* TTL ``GW_MASK_TTL`` seconds (default 600);
* restore runs under a short per-request lock, decrypts, lets the caller map
  the text, and only then deletes the key (single use);
* wrong key or tampered bytes raise :class:`MappingAuthError` and leave the
  record in place for audit.
"""
from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from redis import Redis
from redis.exceptions import RedisError

from .crypto import AESGCMCipher
from .errors import MappingAuthError, MappingBusyError, MappingFormatError, MappingNotFound
from .logging_redaction import get_logger

LOGGER = get_logger("gw_masking.store")
KEY_PREFIX = "gw:mask:"
MAPPING_SCHEMA = "gw.mask.mapping/1"

_RELEASE_LOCK_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
"""


def mapping_key(request_id: str) -> str:
    return KEY_PREFIX + request_id


def lock_key(request_id: str) -> str:
    return KEY_PREFIX + request_id + ":lock"


class MappingStore:
    def __init__(
        self,
        redis_client: Redis,
        cipher: AESGCMCipher,
        *,
        ttl_seconds: int = 600,
        lock_ttl_ms: int = 5000,
        lock_wait_ms: int = 1500,
    ) -> None:
        self._redis = redis_client
        self._cipher = cipher
        self._ttl = ttl_seconds
        self._lock_ttl_ms = lock_ttl_ms
        self._lock_wait_ms = lock_wait_ms

    @property
    def ttl_seconds(self) -> int:
        return self._ttl

    def save(self, request_id: str, mapping: dict[str, Any]) -> None:
        payload = json.dumps(
            mapping, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        token = self._cipher.encrypt(payload, aad=request_id)
        try:
            self._redis.setex(mapping_key(request_id), self._ttl, token)
        except RedisError as exc:
            LOGGER.error("mapping store unavailable request id=%s", request_id)
            raise MappingBusyError("映射存储暂不可用，已中止本次调用") from exc
        LOGGER.info(
            "mapping stored request id=%s entries=%d ttl=%ds",
            request_id,
            len(mapping.get("entries", [])),
            self._ttl,
        )

    def ttl(self, request_id: str) -> int:
        return int(self._redis.ttl(mapping_key(request_id)))

    def exists(self, request_id: str) -> bool:
        return bool(self._redis.exists(mapping_key(request_id)))

    def delete(self, request_id: str) -> int:
        return int(self._redis.delete(mapping_key(request_id)))

    @contextmanager
    def consume(self, request_id: str) -> Iterator[dict[str, Any]]:
        """Lock, read, decrypt, yield the mapping, delete after success."""
        token = self._acquire(request_id)
        try:
            raw = self._redis.get(mapping_key(request_id))
            if raw is None:
                raise MappingNotFound(
                    "没有可还原的映射表：请求不存在、已过期或已还原过"
                )
            if isinstance(raw, bytes):
                raw = raw.decode("ascii", errors="strict")
            plaintext = self._cipher.decrypt(raw, aad=request_id)
            try:
                mapping = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise MappingFormatError("映射表解密后不是合法 JSON") from None
            LOGGER.debug(
                "mapping decrypted request id=%s entries=%d",
                request_id,
                len(mapping.get("entries", [])),
            )
            yield mapping
            self._redis.delete(mapping_key(request_id))
            LOGGER.info("mapping deleted after restore request id=%s", request_id)
        except MappingAuthError:
            LOGGER.warning(
                "mapping authentication failed request id=%s (record kept)",
                request_id,
            )
            raise
        finally:
            self._release(request_id, token)

    def _acquire(self, request_id: str) -> str:
        token = uuid.uuid4().hex
        deadline = time.monotonic() + self._lock_wait_ms / 1000.0
        while True:
            if self._redis.set(
                lock_key(request_id), token, nx=True, px=self._lock_ttl_ms
            ):
                return token
            if time.monotonic() >= deadline:
                raise MappingBusyError("同一 request_id 的还原正在进行，请稍后重试")
            time.sleep(0.01)

    def _release(self, request_id: str, token: str) -> None:
        try:
            self._redis.eval(_RELEASE_LOCK_LUA, 1, lock_key(request_id), token)
        except RedisError:
            # The lock has a TTL, so a failed release cannot deadlock the key.
            LOGGER.warning("mapping lock release failed request id=%s", request_id)
