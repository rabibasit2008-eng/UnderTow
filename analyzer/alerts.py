"""Alert manager: turns detector candidates into stored alerts.

Candidates with the same (rule, key) that keep arriving while the problem is
ongoing are merged into one alert (its last_ts, hit count and peak value are
updated). After `cooldown` seconds without a new candidate, the next one opens
a new alert.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .detectors.base import AlertCandidate

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass(slots=True)
class Alert:
    id: int
    rule: str
    family: str
    key: tuple
    severity: str
    first_ts: float
    last_ts: float
    src: str | None
    dst: str | None
    value: float          # peak value seen
    threshold: float
    window: float
    summary: str
    reasons: list[str]
    details: dict
    hits: int = 1
    evidence_ids: set = field(default_factory=set)
    evidence_cap: int = 100

    def to_dict(self) -> dict:
        return {"id": self.id, "rule": self.rule, "family": self.family, "severity": self.severity,
                "first_ts": self.first_ts, "last_ts": self.last_ts, "src": self.src, "dst": self.dst,
                "value": self.value, "threshold": self.threshold, "window": self.window,
                "summary": self.summary, "reasons": self.reasons, "details": self.details, "hits": self.hits,
                "evidence_count": len(self.evidence_ids)}


class AlertManager:
    def __init__(self, storage, cooldowns: dict[str, float], evidence_cap: int = 100, id_start: int = 1):
        self.storage = storage
        self.cooldowns = cooldowns
        self.evidence_cap = evidence_cap
        self.active: dict[tuple, Alert] = {}
        self.all_alerts: list[Alert] = []
        self.next_id = id_start
        self.listeners: list[Callable[[Alert, bool], None]] = []

    def process(self, candidates: list[AlertCandidate]) -> list[tuple[Alert, bool]]:
        results = []
        for c in candidates:
            k = (c.rule, c.key)
            alert = self.active.get(k)
            if alert is not None and c.ts - alert.last_ts <= self.cooldowns.get(c.rule, 30.0):
                self._update(alert, c)
                results.append((alert, False))
            else:
                alert = self._open(c)
                self.active[k] = alert
                results.append((alert, True))
        for alert, is_new in results:
            for fn in self.listeners:
                fn(alert, is_new)
        return results

    def _open(self, c: AlertCandidate) -> Alert:
        alert = Alert(id=self.next_id, rule=c.rule, family=c.family, key=c.key, severity=c.severity,
                      first_ts=c.ts, last_ts=c.ts, src=c.src, dst=c.dst, value=c.value, threshold=c.threshold,
                      window=c.window, summary=c.summary, reasons=c.reasons, details=c.details,
                      evidence_cap=self.evidence_cap)
        self.next_id += 1
        self.all_alerts.append(alert)
        new_evidence = self._take_evidence(alert, c)
        if self.storage is not None:
            self.storage.insert_alert(alert)
            self.storage.add_evidence(alert.id, new_evidence)
        return alert

    def _update(self, alert: Alert, c: AlertCandidate) -> None:
        alert.last_ts = max(alert.last_ts, c.ts)
        alert.hits += 1
        if SEVERITY_ORDER.get(c.severity, 0) > SEVERITY_ORDER.get(alert.severity, 0):
            alert.severity = c.severity
        if c.value >= alert.value:
            # Keep the explanation of the strongest observation.
            alert.value = c.value
            alert.summary, alert.reasons, alert.details = c.summary, c.reasons, c.details
            alert.window = c.window
            if c.dst is not None:
                alert.dst = c.dst
        alert.details = dict(alert.details, peak_value=alert.value, hits=alert.hits,
                             duration=round(alert.last_ts - alert.first_ts, 3))
        new_evidence = self._take_evidence(alert, c)
        if self.storage is not None:
            self.storage.update_alert(alert)
            self.storage.add_evidence(alert.id, new_evidence)

    def _take_evidence(self, alert: Alert, c: AlertCandidate) -> list:
        fresh = []
        for rec in c.evidence:
            if len(alert.evidence_ids) >= alert.evidence_cap:
                break
            if rec.id not in alert.evidence_ids:
                alert.evidence_ids.add(rec.id)
                fresh.append(rec)
        return fresh

    def expire(self, now: float) -> None:
        for k in [k for k, a in self.active.items() if now - a.last_ts > self.cooldowns.get(a.rule, 30.0)]:
            del self.active[k]
