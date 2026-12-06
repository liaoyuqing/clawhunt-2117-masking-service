"""Append-only audit trail for the mask switch.

Each toggle writes one JSON line to ``GW_AUDIT_LOG`` and pushes the same record
to a capped Redis list, so the gateway has a local file and a queryable stream.
Audit records contain no message text and no mapping values.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from redis import Redis
from redis.exceptions import RedisError

from .errors import AuditWriteError
from .logging_redaction import get_logger

LOGGER = get_logger("gw_masking.audit")
AUDIT_SCHEMA = "gw.audit/1"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class AdminActor:
    """Role stub: the auth service supplies id and roles to the gateway."""

    actor_id: str
    roles: frozenset[str]
    source: str = "role-stub"

    @property
    def is_gateway_admin(self) -> bool:
        return "gateway_admin" in self.roles


class AuditLog:
    def __init__(
        self,
        path: Path,
        redis_client: Redis | None = None,
        *,
        list_key: str = "gw:audit:mask_toggle",
        max_entries: int = 1000,
    ) -> None:
        self._path = Path(path)
        self._redis = redis_client
        self._list_key = list_key
        self._max_entries = max_entries
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def record(self, event: str, payload: dict[str, Any]) -> dict[str, Any]:
        entry = {"schema": AUDIT_SCHEMA, "event": event, "at": utc_now_iso()}
        entry.update(payload)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        try:
            self._append_file(line)
            self._push_redis(line)
        except (OSError, RedisError) as exc:
            LOGGER.error("audit write failed event=%s", event)
            raise AuditWriteError("审计记录写入失败，操作已拒绝") from exc
        LOGGER.info(
            "audit written event=%s actor=%s enabled=%s",
            event,
            payload.get("actor_id", "-"),
            payload.get("enabled", "-"),
        )
        return entry

    def _append_file(self, line: str) -> None:
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()

    def _push_redis(self, line: str) -> None:
        if self._redis is None:
            return
        self._redis.lpush(self._list_key, line)
        self._redis.ltrim(self._list_key, 0, self._max_entries - 1)

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        if self._redis is not None:
            rows = self._redis.lrange(self._list_key, 0, max(0, limit - 1))
            return [json.loads(row) for row in rows]
        return self._tail_file(limit)

    def _tail_file(self, limit: int) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        lines: Iterable[str] = self._path.read_text(encoding="utf-8").splitlines()
        selected = [line for line in lines if line.strip()][-limit:]
        return [json.loads(line) for line in selected]
