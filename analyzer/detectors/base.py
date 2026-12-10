"""Shared pieces for detectors: the alert candidate, a sliding time window, formatting."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Hashable, Iterable

from ..flows import Flow, FlowEvent
from ..packet import PacketRecord


@dataclass(slots=True)
class AlertCandidate:
    """What a detector reports. The AlertManager turns candidates into stored alerts."""
    rule: str
    family: str                 # "rule" (rule-based baseline) or "stat" (statistical detector)
    key: tuple                  # identifies "the same ongoing problem" for de-duplication
    severity: str               # low, medium, high
    ts: float                   # detection time (capture clock)
    src: str | None
    dst: str | None
    value: float                # the measured quantity that crossed the threshold
    threshold: float
    window: float               # seconds the measurement covers
    summary: str                # one-sentence explanation
    reasons: list[str]          # the facts behind it, in order
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[PacketRecord] = field(default_factory=list)


class Detector:
    name = "detector"
    family = "rule"

    def on_packet(self, rec: PacketRecord, flow: Flow | None) -> list[AlertCandidate]:
        return []

    def on_flow_event(self, ev: FlowEvent) -> list[AlertCandidate]:
        return []

    def on_second(self, second: int) -> list[AlertCandidate]:
        """Called once the clock has passed the end of `second`."""
        return []

    def housekeeping(self, now: float) -> None:
        """Drop per-host state that has gone idle."""


class SlidingWindow:
    """Items with timestamps; items older than `span` seconds are dropped by prune().

    Also counts how many items carry each key, so "distinct keys in the window"
    is O(1).
    """
    __slots__ = ("span", "items", "keys")

    def __init__(self, span: float):
        self.span = span
        self.items: deque = deque()
        self.keys: Counter = Counter()

    def add(self, ts: float, item: Any, key: Hashable = None) -> None:
        self.items.append((ts, item, key))
        if key is not None:
            self.keys[key] += 1

    def prune(self, now: float) -> None:
        limit = now - self.span
        items, keys = self.items, self.keys
        while items and items[0][0] < limit:
            _, _, key = items.popleft()
            if key is not None:
                keys[key] -= 1
                if keys[key] <= 0:
                    del keys[key]

    def __len__(self) -> int:
        return len(self.items)

    def distinct(self) -> int:
        return len(self.keys)

    def values(self) -> Iterable[Any]:
        return (item for _, item, _ in self.items)

    def first_ts(self) -> float | None:
        return self.items[0][0] if self.items else None


def severity_for(value: float, threshold: float, high_ratio: float) -> str:
    return "high" if threshold > 0 and value >= threshold * high_ratio else "medium"


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} GB"


def fmt_num(x: float) -> str:
    return f"{x:g}" if abs(x) < 1e6 else f"{x:.3g}"


def compact_ports(ports: Iterable[int], limit: int = 20) -> str:
    """[1,2,3,5,7,8] -> '1-3, 5, 7-8' (at most `limit` ranges)."""
    ps = sorted(set(p for p in ports if p is not None))
    if not ps:
        return "-"
    ranges = []
    start = prev = ps[0]
    for p in ps[1:]:
        if p == prev + 1:
            prev = p
            continue
        ranges.append((start, prev))
        start = prev = p
    ranges.append((start, prev))
    parts = [f"{a}" if a == b else f"{a}-{b}" for a, b in ranges[:limit]]
    if len(ranges) > limit:
        parts.append(f"... (+{len(ranges) - limit} more)")
    return ", ".join(parts)


def collect_evidence(groups: Iterable[Iterable[PacketRecord]], limit: int) -> list[PacketRecord]:
    """Merge packet lists, drop duplicates, keep time order, cap at `limit`.

    When over the limit, keep the earliest half and the latest half so the
    evidence shows both how the activity started and what it looked like at
    detection time.
    """
    seen: dict[int, PacketRecord] = {}
    for group in groups:
        for rec in group:
            seen.setdefault(rec.id, rec)
    recs = sorted(seen.values(), key=lambda r: (r.ts, r.id))
    if len(recs) <= limit:
        return recs
    head = limit // 2
    return recs[:head] + recs[len(recs) - (limit - head):]
