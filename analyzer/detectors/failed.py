"""Rule 2 - Repeated failed connection attempts.

A connection attempt has failed when the flow table sees one of:
  refused          - the server answered the SYN with RST
  timeout          - no SYN-ACK arrived within `flows.syn_timeout` seconds
  icmp-unreachable - an ICMP destination-unreachable came back for it
Fires when one source has at least `max_failures` failed attempts against one
destination within `window` seconds.
"""

from __future__ import annotations

from collections import Counter

from ..flows import FlowEvent
from .base import (AlertCandidate, Detector, SlidingWindow, collect_evidence, compact_ports, fmt_num,
                   severity_for)

REASON_TEXT = {"refused": "turned away with a reset", "timeout": "never answered",
               "icmp-unreachable": "bounced back as unreachable"}


class FailedConnectionsDetector(Detector):
    name = "failed_connections"

    def __init__(self, cfg: dict):
        self.window = float(cfg["window"])
        self.max_failures = int(cfg["max_failures"])
        self.evidence_max = int(cfg["evidence_max"])
        self.high_ratio = float(cfg["severity_high_ratio"])
        self.by_pair: dict[tuple[str, str], SlidingWindow] = {}
        self.last_emit: dict[tuple[str, str], float] = {}
        self.pending: dict[tuple[str, str], float] = {}

    def on_flow_event(self, ev: FlowEvent) -> list[AlertCandidate]:
        if ev.kind != "failed":
            return []
        f, ts = ev.flow, ev.ts
        pair = (f.client_ip, f.server_ip)
        w = self.by_pair.get(pair)
        if w is None:
            w = self.by_pair[pair] = SlidingWindow(self.window)
        w.add(ts, ev, key=f.server_port)
        w.prune(ts)
        n = len(w)
        if n < self.max_failures:
            return []
        last = self.last_emit.get(pair)
        if last is not None and ts - last < 1.0:
            self.pending[pair] = ts      # reported by on_second() as a catch-up update
            return []
        self.pending.pop(pair, None)
        self.last_emit[pair] = ts
        return [self._candidate(pair, ts, w, n)]

    def on_second(self, second: int) -> list[AlertCandidate]:
        out = []
        for pair, ts in self.pending.items():
            w = self.by_pair.get(pair)
            if w is not None and len(w) >= self.max_failures:
                self.last_emit[pair] = ts
                out.append(self._candidate(pair, ts, w, len(w)))
        self.pending.clear()
        return out

    def _candidate(self, pair, ts, w: SlidingWindow, n: int) -> AlertCandidate:
        src, dst = pair
        events = list(w.values())
        reasons_count = Counter(e.reason for e in events)
        ports = Counter(e.flow.server_port for e in events)
        span = max(ts - (w.first_ts() or ts), 0.001)
        breakdown = ", ".join(f"{c} {REASON_TEXT.get(r, r)}" for r, c in reasons_count.most_common())
        if len(ports) == 1:
            port = next(iter(ports))
            summary = (f"{src} kept getting turned away by port {port} on {dst}: {n} failed tries in "
                       f"{fmt_num(self.window)} s (limit is {self.max_failures}). Could be password guessing")
        else:
            summary = (f"{src} got turned away {n} times trying {len(ports)} ports on {dst} in "
                       f"{fmt_num(self.window)} s (limit is {self.max_failures}). Probably poking at closed ports")
        reasons = [
            f"The rule: we raise an alert if one machine fails to connect to the same machine {self.max_failures} "
            f"or more times within {fmt_num(self.window)} s.",
            "A failed try is one that gets turned away with a reset, never gets a reply, or comes back as unreachable.",
            f"What we saw: {n} failed tries in {span:.1f} s ({breakdown}).",
            "Ports it tried: " + ", ".join(f"{p} x{c}" for p, c in ports.most_common(8))
            + ("" if len(ports) <= 8 else f" (all: {compact_ports(ports)})") + ".",
        ]
        evidence = collect_evidence((e.packets for e in events), self.evidence_max)
        return AlertCandidate(
            rule=self.name, family=self.family, key=pair,
            severity=severity_for(n, self.max_failures, self.high_ratio), ts=ts, src=src, dst=dst,
            value=n, threshold=self.max_failures, window=self.window, summary=summary, reasons=reasons,
            details={"failures": n, "reasons": dict(reasons_count), "ports": {str(p): c for p, c in ports.items()},
                     "failures_per_sec": round(n / span, 2)},
            evidence=evidence,
        )

    def housekeeping(self, now: float) -> None:
        for k in list(self.by_pair):
            self.by_pair[k].prune(now)
            if not self.by_pair[k]:
                del self.by_pair[k]
        for k in [k for k, t in self.last_emit.items() if now - t > self.window]:
            del self.last_emit[k]
