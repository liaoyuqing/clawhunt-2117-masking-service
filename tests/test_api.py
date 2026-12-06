"""HTTP surface: mask, unmask, relay, config and error mapping."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from gw_masking import MaskingService
from gw_masking.api.app import create_app
from gw_masking.config import PLACEHOLDER_NOTICE

from conftest import EMAIL_A, IDNO_A, PHONE_A


@pytest.fixture()
def client(service: MaskingService) -> TestClient:
    return TestClient(create_app(service=service))


def test_mask_endpoint_returns_count_and_header(client: TestClient) -> None:
    response = client.post(
        "/api/gw/mask",
        json={
            "request_id": "api-mask-1",
            "messages": [
                {"role": "system", "content": "助手"},
                {
                    "role": "user",
                    "content": f"手机 {PHONE_A}，邮箱 {EMAIL_A}，证件 {IDNO_A}",
                },
            ],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["masked_entity_count"] == 3
    assert body["distinct_entity_count"] == 3
    assert body["ttl_seconds"] == 600
    assert body["messages"][0]["content"].endswith(PLACEHOLDER_NOTICE)
    assert "[[PHONE_1]]" in body["messages"][1]["content"]
    assert response.headers["x_gw.masked_entity_count"] == "3"


def test_unmask_roundtrip_and_single_use(client: TestClient) -> None:
    masked = client.post(
        "/api/gw/mask",
        json={
            "request_id": "api-unmask-1",
            "messages": [{"role": "user", "content": f"电话 {PHONE_A}"}],
        },
    ).json()["messages"][1]["content"]
    first = client.post(
        "/api/gw/unmask",
        json={"request_id": "api-unmask-1", "masked_text": masked},
    )
    assert first.status_code == 200
    assert first.json()["text"] == f"电话 {PHONE_A}"
    assert first.json()["restored_count"] == 1
    second = client.post(
        "/api/gw/unmask",
        json={"request_id": "api-unmask-1", "masked_text": masked},
    )
    assert second.status_code == 404
    assert second.json()["error"]["code"] == "MAPPING_NOT_FOUND"


def test_config_endpoint_and_admin_toggle(client: TestClient) -> None:
    config = client.get("/api/gw/config").json()
    assert config["mask_enabled"] is True
    assert config["ttl_seconds"] == 600
    denied = client.post(
        "/api/gw/config/mask",
        json={
            "enabled": False,
            "actor_id": "ops-07",
            "actor_role": "gateway_viewer",
            "reason": "非管理员尝试关闭脱敏",
        },
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "PERMISSION_DENIED"
    accepted = client.post(
        "/api/gw/config/mask",
        json={
            "enabled": False,
            "actor_id": "gw-admin-01",
            "actor_role": "gateway_admin",
            "reason": "P1 演练：临时关闭脱敏",
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["mask_enabled"] is False
    masked = client.post(
        "/api/gw/mask",
        json={
            "request_id": "api-off-1",
            "messages": [{"role": "user", "content": f"电话 {PHONE_A}"}],
        },
    ).json()
    assert masked["masked_entity_count"] == 0
    assert masked["mask_enabled"] is False
    assert masked["messages"] == [{"role": "user", "content": f"电话 {PHONE_A}"}]


def test_request_validation(client: TestClient) -> None:
    empty = client.post("/api/gw/mask", json={"request_id": "api-bad-1", "messages": []})
    assert empty.status_code == 422
    bad_id = client.post(
        "/api/gw/mask",
        json={"request_id": "bad id!", "messages": [{"role": "user", "content": "x"}]},
    )
    assert bad_id.status_code == 422
    bad_role = client.post(
        "/api/gw/mask",
        json={"request_id": "api-bad-2", "messages": [{"role": "USER", "content": "x"}]},
    )
    assert bad_role.status_code == 422


def test_mask_and_send_endpoint(client: TestClient) -> None:
    response = client.post(
        "/api/gw/mask-and-send",
        json={
            "request_id": "api-relay-1",
            "messages": [{"role": "user", "content": f"电话 {PHONE_A}"}],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    payload_text = json.dumps(body["provider_payload"], ensure_ascii=False)
    assert PHONE_A not in payload_text
    assert "[[PHONE_1]]" in payload_text
    assert body["provider_response"]["choices"][0]["finish_reason"] == "stop"
    assert response.headers["x_gw.masked_entity_count"] == "1"


def test_healthz(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "mask_enabled": True}
