"""Rule 1 - Connection burst / port scan.

Fires when one source, within `window` seconds, either
  (a) makes at least `max_attempts` new connection attempts (to anywhere), or
  (b) touches at least `max_distinct_ports` different ports on one destination.
(b) is the classic vertical port scan; (a) also catches horizontal sweeps and
connection floods.
"""

from __future__ import annotations

from collections import Counter

from ..flows import FlowEvent
from .base import (AlertCandidate, Detector, SlidingWindow, collect_evidence, compact_ports, fmt_num,
                   severity_for)

OUTCOME_LABELS = {
    "ESTABLISHED": "got through (port open)", "CLOSING": "got through (port open)", "CLOSED": "got through (port open)",
    "RESET": "got through, then cut off", "REJECTED": "turned away", "TIMEOUT": "never answered",
    "SYN_SENT": "still waiting", "ACTIVE": "UDP, nothing went wrong",
}


class ConnectionBurstDetector(Detector):
    name = "connection_burst"

    def __init__(self, cfg: dict):
        self.window = float(cfg["window"])
        self.max_attempts = int(cfg["max_attempts"])
        self.max_ports = int(cfg["max_distinct_ports"])
        self.evidence_max = int(cfg["evidence_max"])
        self.high_ratio = float(cfg["severity_high_ratio"])
        self.by_src: dict[str, SlidingWindow] = {}            # attempts per source, key = (dst, port)
        self.ports: dict[tuple[str, str], SlidingWindow] = {}  # per (src, dst), key = port
        self.last_emit: dict[str, float] = {}
        self.pending: dict[str, tuple[str, float]] = {}       # src -> (dst, ts) of an unreported update

    def on_flow_event(self, ev: FlowEvent) -> list[AlertCandidate]:
        if ev.kind != "attempt":
            return []
        f, ts = ev.flow, ev.ts
        src, dst, port = f.client_ip, f.server_ip, f.server_port
        w = self.by_src.get(src)
        if w is None:
            w = self.by_src[src] = SlidingWindow(self.window)
        w.add(ts, (f, ev.packets[0]), key=(dst, port))
        w.prune(ts)
        pw = self.ports.get((src, dst))
        if pw is None:
            pw = self.ports[(src, dst)] = SlidingWindow(self.window)
        pw.add(ts, port, key=port)
        pw.prune(ts)

        attempts = len(w)
        distinct_ports = pw.distinct()
        by_ports = distinct_ports >= self.max_ports
        by_attempts = attempts >= self.max_attempts
        if not (by_ports or by_attempts):
            return []
        # While the burst continues, report at most once per second (the AlertManager
        # merges these into one ongoing alert); on_second() sends a catch-up update so the
        # alert always ends up showing the latest counts.
        last = self.last_emit.get(src)
        if last is not None and ts - last < 1.0:
            self.pending[src] = (dst, ts)
            return []
        self.pending.pop(src, None)
        self.last_emit[src] = ts
        return [self._evaluate(src, dst, ts)]

    def _evaluate(self, src: str, dst: str, ts: float) -> AlertCandidate:
        w, pw = self.by_src[src], self.ports[(src, dst)]
        attempts, distinct_ports = len(w), pw.distinct()
        by_ports = distinct_ports >= self.max_ports
        return self._candidate(src, dst, ts, w, pw, attempts, distinct_ports, by_ports)

    def on_second(self, second: int) -> list[AlertCandidate]:
        out = []
        for src, (dst, ts) in self.pending.items():
            if src in self.by_src and (src, dst) in self.ports:
                self.last_emit[src] = ts
                out.append(self._evaluate(src, dst, ts))
        self.pending.clear()
        return out

    def _candidate(self, src, dst, ts, w, pw, attempts, distinct_ports, by_ports) -> AlertCandidate:
        flows = [item[0] for item in w.values()]
        targets = Counter(f.server_ip for f in flows)
        outcomes = Counter(OUTCOME_LABELS.get(f.state, f.state) for f in flows)
        protos = Counter(f.proto for f in flows)
        span = max(ts - (w.first_ts() or ts), 0.001)
        if by_ports:
            value, threshold, metric = distinct_ports, self.max_ports, "distinct_ports"
            summary = (f"{src} knocked on {distinct_ports} different ports on {dst} in {fmt_num(self.window)} s "
                       f"(limit is {self.max_ports}). Looks like a port scan")
            alert_dst = dst
        else:
            value, threshold, metric = attempts, self.max_attempts, "attempts"
            summary = (f"{src} opened {attempts} new connections to {len(targets)} "
                       f"{'machine' if len(targets) == 1 else 'machines'} in {fmt_num(self.window)} s "
                       f"(limit is {self.max_attempts})")
            alert_dst = targets.most_common(1)[0][0] if len(targets) == 1 else None
        dst_ports = list(pw.keys) if by_ports else [f.server_port for f in flows]
        reasons = [
            f"The rule: we raise an alert if one machine opens {self.max_attempts} or more connections, or tries "
            f"{self.max_ports} or more ports on the same machine, within {fmt_num(self.window)} s.",
            f"What we saw: {attempts} tries from {src} in {fmt_num(self.window)} s "
            f"(about {attempts / span:.1f} a second), hitting {distinct_ports} different ports on {dst}.",
            "Ports it tried: " + compact_ports(dst_ports) + ".",
            "How those went: " + ", ".join(f"{n} {label}" for label, n in outcomes.most_common()) + ".",
        ]
        if len(targets) > 1:
            reasons.append("Machines it went after: " + ", ".join(f"{h} ({n})" for h, n in targets.most_common(5)) + ".")
        evidence = collect_evidence(([pkt] + f.evidence for f, pkt in w.values()), self.evidence_max)
        return AlertCandidate(
            rule=self.name, family=self.family, key=(src,),
            severity=severity_for(value, threshold, self.high_ratio), ts=ts, src=src, dst=alert_dst,
            value=value, threshold=threshold, window=self.window, summary=summary, reasons=reasons,
            details={"metric": metric, "attempts": attempts, "distinct_ports_on_dst": distinct_ports,
                     "targets": dict(targets.most_common(10)), "outcomes": dict(outcomes),
                     "protocols": dict(protos), "attempts_per_sec": round(attempts / span, 2)},
            evidence=evidence,
        )

    def housekeeping(self, now: float) -> None:
        for store in (self.by_src, self.ports):
            for k in list(store):
                store[k].prune(now)
                if not store[k]:
                    del store[k]
        for src in [s for s, t in self.last_emit.items() if now - t > self.window]:
            del self.last_emit[src]
