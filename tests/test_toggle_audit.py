"""Feature switch: admin-only, audited, fail-closed, and honest when disabled."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from gw_masking import AuditWriteError, InvalidRequestError, PermissionDeniedError, Settings, build_service
from gw_masking.service import MaskingService

from conftest import FIXTURE_KEY, PHONE_A


def _records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_default_is_enabled(service: MaskingService) -> None:
    assert service.is_mask_enabled() is True


def test_admin_can_disable_and_audit_records_who_when_why(
    service: MaskingService, admin, audit_path: Path
) -> None:
    reason = "P1 网关故障演练：临时关闭脱敏 10 分钟"
    service.set_mask_enabled(False, admin, reason)
    assert service.is_mask_enabled() is False
    records = [row for row in _records(audit_path) if row["event"] == "mask_toggle"]
    assert len(records) == 1
    entry = records[0]
    assert entry["actor_id"] == "gw-admin-01"
    assert entry["actor_role"] == ["gateway_admin"]
    assert entry["enabled"] is False
    assert entry["previous"] is True
    assert entry["changed"] is True
    assert entry["reason"] == reason
    assert entry["at"].endswith("Z")
    assert entry["schema"] == "gw.audit/1"
    assert PHONE_A not in audit_path.read_text(encoding="utf-8")


def test_disabled_switch_leaves_text_untouched_and_counts_zero(
    service: MaskingService, admin, redis_client
) -> None:
    service.set_mask_enabled(False, admin, "演练关闭脱敏功能")
    text = f"手机 {PHONE_A}"
    result = service.mask([{"role": "user", "content": text}], "req-off-1")
    assert result.mask_enabled is False
    assert result.masked_entity_count == 0
    assert result.distinct_entity_count == 0
    assert result.messages == [{"role": "user", "content": text}]
    assert result.ttl_seconds == 0
    assert redis_client.exists("gw:mask:req-off-1") == 0


def test_admin_can_reenable(service: MaskingService, admin, audit_path: Path) -> None:
    service.set_mask_enabled(False, admin, "演练关闭脱敏功能")
    service.set_mask_enabled(True, admin, "演练结束恢复脱敏功能")
    assert service.is_mask_enabled() is True
    result = service.mask(
        [{"role": "user", "content": f"手机 {PHONE_A}"}],
        "req-on-1",
    )
    assert result.masked_entity_count == 1
    events = [row["event"] for row in _records(audit_path)]
    assert events.count("mask_toggle") == 2


def test_non_admin_cannot_toggle_and_denial_is_audited(
    service: MaskingService, viewer, audit_path: Path
) -> None:
    with pytest.raises(PermissionDeniedError) as excinfo:
        service.set_mask_enabled(False, viewer, "非管理员尝试关闭")
    assert excinfo.value.code == "PERMISSION_DENIED"
    assert service.is_mask_enabled() is True
    denied = [row for row in _records(audit_path) if row["event"] == "mask_toggle_denied"]
    assert len(denied) == 1
    assert denied[0]["actor_id"] == "ops-07"
    assert denied[0]["reason"] == "missing_gateway_admin"


def test_reason_is_required(service: MaskingService, admin, audit_path: Path) -> None:
    with pytest.raises(InvalidRequestError):
        service.set_mask_enabled(False, admin, "no")
    assert service.is_mask_enabled() is True
    assert _records(audit_path) == []


def test_audit_failure_blocks_the_change(
    settings: Settings, admin, redis_client, tmp_path: Path
) -> None:
    broken = build_service(replace(settings, audit_path=tmp_path), redis_client=redis_client)
    with pytest.raises(AuditWriteError):
        broken.set_mask_enabled(False, admin, "审计不可用时关闭脱敏")
    assert broken.is_mask_enabled() is True


def test_env_default_off_applies_without_redis_override(monkeypatch, redis_client) -> None:
    monkeypatch.setenv("GW_MASK_ENABLED", "false")
    monkeypatch.setenv("GW_MASK_KEY", FIXTURE_KEY)
    env_settings = Settings.from_env()
    assert env_settings.mask_enabled_default is False
    env_service = build_service(env_settings, redis_client=redis_client)
    assert env_service.is_mask_enabled() is False
