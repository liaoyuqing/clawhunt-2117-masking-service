"""Per-request placeholder allocation.

Numbering is per type and follows first appearance; the same value inside one
request always maps to the same placeholder, regardless of role or position.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .detectors import KINDS


@dataclass
class PlaceholderAllocator:
    _by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=lambda: {kind: 0 for kind in KINDS})

    def allocate(self, kind: str, value: str) -> str:
        if kind not in self._counters:
            raise ValueError(f"未知占位符类型: {kind}")
        key = (kind, value)
        existing = self._by_value.get(key)
        if existing is not None:
            return existing
        self._counters[kind] += 1
        placeholder = f"[[{kind}_{self._counters[kind]}]]"
        self._by_value[key] = placeholder
        return placeholder

    @property
    def entries(self) -> list[dict[str, str]]:
        return [
            {"placeholder": placeholder, "kind": kind, "value": value}
            for (kind, value), placeholder in self._by_value.items()
        ]

    def __len__(self) -> int:
        return len(self._by_value)
