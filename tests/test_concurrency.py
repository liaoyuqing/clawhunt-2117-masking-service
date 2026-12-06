"""Concurrency: Redis is the only shared state, so workers must agree."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from gw_masking import MappingNotFound, MaskingService, Settings, build_service

from conftest import EMAIL_A, PHONE_A, PHONE_B


def test_concurrent_mask_same_request_id_is_deterministic(
    service: MaskingService, redis_client
) -> None:
    messages = [
        {"role": "system", "content": "客服助手"},
        {"role": "user", "content": f"{PHONE_A} / {PHONE_B} / {EMAIL_A}"},
    ]

    def worker(_: int) -> str:
        result = service.mask(messages, "conc-mask-1")
        assert result.masked_entity_count == 3
        return result.messages[1]["content"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        texts = list(pool.map(worker, range(8)))
    assert len(set(texts)) == 1
    assert "[[PHONE_1]]" in texts[0]
    assert "[[PHONE_2]]" in texts[0]
    assert redis_client.exists("gw:mask:conc-mask-1") == 1


def test_concurrent_restore_has_exactly_one_winner(
    service: MaskingService, redis_client
) -> None:
    masked = service.mask(
        [{"role": "user", "content": f"电话 {PHONE_A}"}],
        "conc-restore-1",
    ).messages[1]["content"]

    def worker(_: int):
        try:
            return service.restore(masked, "conc-restore-1").text
        except MappingNotFound:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))
    winners = [item for item in results if item is not None]
    assert len(winners) == 1
    assert winners[0] == f"电话 {PHONE_A}"
    assert redis_client.exists("gw:mask:conc-restore-1") == 0


def test_two_workers_share_mapping_state(settings: Settings, redis_client) -> None:
    first = build_service(settings, redis_client=redis_client)
    second = build_service(settings, redis_client=redis_client)
    masked = first.mask(
        [{"role": "user", "content": f"邮箱 {EMAIL_A}"}],
        "conc-two-workers-1",
    ).messages[1]["content"]
    restored = second.restore(masked, "conc-two-workers-1")
    assert restored.text == f"邮箱 {EMAIL_A}"
    assert redis_client.exists("gw:mask:conc-two-workers-1") == 0
