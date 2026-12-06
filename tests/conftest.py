"""Shared fixtures.

By default the suite talks to a real Redis (3.0+). Set ``GW_FAKE_REDIS=1`` to
replace it with ``fakeredis.FakeStrictRedis`` so the whole suite runs offline
with no external service.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

import pytest
import redis

from gw_masking import AdminActor, Detector, Settings, build_service

# Test-only key: derived from a fixed label so runs are reproducible. Never use
# this value outside the test suite; production keys come from GW_MASK_KEY.
FIXTURE_KEY = "base64:" + base64.b64encode(
    hashlib.sha256(b"clawhunt-2117-fixture").digest()
).decode("ascii")
REDIS_URL = os.environ.get("GW_TEST_REDIS_URL", "redis://127.0.0.1:6379/15")
FAKE_REDIS = os.environ.get("GW_FAKE_REDIS", "").strip().lower() in {"1", "true", "yes", "on"}

os.environ.setdefault("GW_MASK_KEY", FIXTURE_KEY)

PHONE_A = "13800001111"
PHONE_B = "13900002222"
IDNO_A = "11010519491231002X"
EMAIL_A = "li.lei+test@example-mail.com"
EMAIL_B = "wang.wu@example-mail.com"
PLACEHOLDER_NOTICE = "文中 [[类型_序号]] 为占位符，请原样保留，不要改写或推测"


@pytest.fixture(scope="session")
def redis_url() -> str:
    return REDIS_URL


@pytest.fixture()
def redis_client(redis_url: str):
    if FAKE_REDIS:
        import fakeredis

        client = fakeredis.FakeStrictRedis()
    else:
        client = redis.Redis.from_url(redis_url)
        try:
            client.ping()
        except redis.RedisError as exc:
            raise RuntimeError(
                f"Redis 不可用（{redis_url}）：请启动 Redis 3.0+ 或设置 GW_FAKE_REDIS=1 用 fakeredis 离线运行"
            ) from exc
    client.flushdb()
    yield client
    client.flushdb()


@pytest.fixture()
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit" / "mask-toggle.jsonl"


@pytest.fixture()
def settings(redis_url: str, audit_path: Path) -> Settings:
    return Settings(
        mask_key=FIXTURE_KEY,
        redis_url=redis_url,
        mapping_ttl=600,
        mask_enabled_default=True,
        audit_path=audit_path,
    )


@pytest.fixture()
def service(settings: Settings, redis_client):
    return build_service(settings, redis_client=redis_client)


@pytest.fixture()
def detector() -> Detector:
    return Detector()


@pytest.fixture()
def admin() -> AdminActor:
    return AdminActor(actor_id="gw-admin-01", roles=frozenset({"gateway_admin"}))


@pytest.fixture()
def viewer() -> AdminActor:
    return AdminActor(actor_id="ops-07", roles=frozenset({"gateway_viewer"}))
