"""Extension - statistical anomaly detector (compared against the rule-based baseline).

Every `interval` seconds each active host gets a feature vector:
  new_conns         connection attempts it started
  failures          its attempts that failed
  distinct_targets  distinct (destination, port) pairs it tried
  bytes_out         bytes it sent
  pkts_out          packets it sent

Each feature has an exponentially weighted moving average (EWMA) of mean and
variance. A host is compared against its own baseline once it has `host_warmup`
intervals of history, otherwise against the network-wide baseline (all hosts),
which needs `global_warmup` samples before anything can alert.

A feature is anomalous when  z = (value - mean) / max(std, min_std) >= z_threshold
and value >= floor. Anomalous intervals are NOT added to the baselines, so an
attack does not teach the detector that the attack is normal.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field

from ..flows import Flow, FlowEvent
from ..packet import PacketRecord
from .base import AlertCandidate, Detector, fmt_num, human_bytes

FEATURES = ("new_conns", "failures", "distinct_targets", "bytes_out", "pkts_out")
FEATURE_TEXT = {
    "new_conns": "new connections", "failures": "failed connections",
    "distinct_targets": "different places it connected to", "bytes_out": "data sent", "pkts_out": "packets sent",
}


@dataclass(slots=True)
class Ewma:
    mean: float = 0.0
    var: float = 0.0
    n: int = 0

    def update(self, x: float, alpha: float) -> None:
        if self.n == 0:
            self.mean, self.var = x, 0.0
        else:
            diff = x - self.mean
            incr = alpha * diff
            self.mean += incr
            self.var = (1 - alpha) * (self.var + diff * incr)
        self.n += 1


@dataclass(slots=True)
class _Acc:
    new_conns: int = 0
    failures: int = 0
    targets: set = field(default_factory=set)
    bytes_out: int = 0
    pkts_out: int = 0
    evidence: deque | None = None

    def value(self, feature: str) -> float:
        if feature == "distinct_targets":
            return float(len(self.targets))
        return float(getattr(self, feature))


class StatisticalDetector(Detector):
    name = "statistical_anomaly"
    family = "stat"

    def __init__(self, cfg: dict):
        self.interval = float(cfg["interval"])
        self.alpha = float(cfg["alpha"])
        self.z = float(cfg["z_threshold"])
        self.host_warmup = int(cfg["host_warmup"])
        self.global_warmup = int(cfg["global_warmup"])
        self.evidence_max = int(cfg["evidence_max"])
        self.features = {name: (float(v["floor"]), float(v["min_std"])) for name, v in cfg["features"].items()}
        for name in self.features:
            if name not in FEATURES:
                raise ValueError(f"statistical.features: unknown feature {name!r}")
        self.acc: dict[str, _Acc] = {}
        self.host_base: dict[str, dict[str, Ewma]] = {}
        self.global_base: dict[str, Ewma] = {f: Ewma() for f in self.features}
        self.interval_end: float | None = None
        self.last_active: dict[str, float] = {}

    def _get(self, host: str) -> _Acc:
        a = self.acc.get(host)
        if a is None:
            a = self.acc[host] = _Acc(evidence=deque(maxlen=self.evidence_max))
        return a

    def _start(self, ts: float) -> None:
        if self.interval_end is None:
            self.interval_end = math.floor(ts) + self.interval

    def on_packet(self, rec: PacketRecord, flow: Flow | None) -> list[AlertCandidate]:
        if not rec.is_ip:
            return []
        self._start(rec.ts)
        a = self._get(rec.src)
        a.bytes_out += rec.length
        a.pkts_out += 1
        a.evidence.append(rec)
        return []

    def on_flow_event(self, ev: FlowEvent) -> list[AlertCandidate]:
        if ev.kind == "attempt":
            f = ev.flow
            a = self._get(f.client_ip)
            a.new_conns += 1
            a.targets.add((f.server_ip, f.server_port))
        elif ev.kind == "failed":
            self._get(ev.flow.client_ip).failures += 1
        return []

    def on_second(self, second: int) -> list[AlertCandidate]:
        now = second + 1
        if self.interval_end is None or now < self.interval_end:
            return []
        out = self._evaluate(self.interval_end)
        # Skip over empty intervals after a gap in the traffic.
        while self.interval_end <= now:
            self.interval_end += self.interval
        return out

    def _evaluate(self, end_ts: float) -> list[AlertCandidate]:
        out = []
        global_ready = all(b.n >= self.global_warmup for b in self.global_base.values())
        for host, acc in self.acc.items():
            self.last_active[host] = end_ts
            own = self.host_base.get(host)
            use_own = own is not None and all(own[f].n >= self.host_warmup for f in self.features)
            hits = []
            if use_own or global_ready:
                for feat, (floor, min_std) in self.features.items():
                    base = own[feat] if use_own else self.global_base[feat]
                    x = acc.value(feat)
                    std = max(math.sqrt(max(base.var, 0.0)), min_std)
                    z = (x - base.mean) / std
                    if z >= self.z and x >= floor:
                        hits.append((feat, x, base.mean, std, z))
            if hits:
                out.append(self._candidate(host, acc, hits, use_own, end_ts))
                continue
            # Normal interval: learn from it.
            if own is None:
                own = self.host_base[host] = {f: Ewma() for f in self.features}
            for feat in self.features:
                x = acc.value(feat)
                own[feat].update(x, self.alpha)
                self.global_base[feat].update(x, self.alpha)
        self.acc.clear()
        return out

    def _candidate(self, host, acc: _Acc, hits, use_own: bool, end_ts: float) -> AlertCandidate:
        hits.sort(key=lambda h: h[4], reverse=True)
        feat, x, mean, std, z = hits[0]
        baseline = "what this machine usually does" if use_own else "the rest of the network, since this machine is new"

        def show(f, v):
            return human_bytes(v) if f == "bytes_out" else fmt_num(round(v, 1))

        summary = (f"{host} had {show(feat, x)} {FEATURE_TEXT[feat]} in {fmt_num(self.interval)} s, "
                   f"when it usually has about {show(feat, mean)}")
        reasons = [
            f"How it works: we keep a running average of what's normal for each machine (alpha={self.alpha}) "
            f"and alert when something is {fmt_num(self.z)} or more standard deviations above it.",
            f"Here we compared it with {baseline}.",
        ]
        for f, v, m, s, zz in hits:
            reasons.append(f"{FEATURE_TEXT[f].capitalize()}: {show(f, v)}, when normal is about {show(f, m)} "
                           f"give or take {show(f, s)} (z = {zz:.1f}).")
        targets = sorted(acc.targets, key=lambda t: (t[0], t[1] or 0))
        dsts = {d for d, _ in targets}
        return AlertCandidate(
            rule=self.name, family=self.family, key=(host,),
            severity="high" if z >= 2 * self.z else "medium", ts=end_ts, src=host,
            dst=next(iter(dsts)) if len(dsts) == 1 else None,
            value=round(z, 2), threshold=self.z, window=self.interval, summary=summary, reasons=reasons,
            details={"metric": "z_score", "feature": feat, "baseline": "host" if use_own else "global",
                     "anomalies": [{"feature": f, "value": v, "mean": round(m, 2), "std": round(s, 2),
                                    "z": round(zz, 2)} for f, v, m, s, zz in hits],
                     "interval_values": {f: acc.value(f) for f in self.features}},
            evidence=list(acc.evidence),
        )

    def housekeeping(self, now: float) -> None:
        # Forget hosts silent for a long time (their baseline is stale anyway).
        for host in [h for h, t in self.last_active.items() if now - t > 3600]:
            del self.last_active[host]
            self.host_base.pop(host, None)
