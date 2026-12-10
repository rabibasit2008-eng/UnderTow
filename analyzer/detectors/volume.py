"""Rule 3 - Unusually high traffic volume.

Each second, every host's sent ("out") and received ("in") traffic is compared to
fixed limits (`bytes_per_sec`, `packets_per_sec`). A second is "over" if either
limit is reached. The rule fires after `sustain_seconds` consecutive over-limit
seconds, so a short spike does not alert.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from ..flows import Flow
from ..packet import PacketRecord
from .base import AlertCandidate, Detector, fmt_num, human_bytes, severity_for


@dataclass(slots=True)
class _Streak:
    start: int
    last_second: int
    length: int = 0
    total_bytes: int = 0
    total_pkts: int = 0
    peak_bytes: int = 0
    peak_pkts: int = 0
    flow_bytes: Counter = field(default_factory=Counter)
    flows: dict = field(default_factory=dict)


class HighVolumeDetector(Detector):
    name = "high_volume"

    def __init__(self, cfg: dict):
        self.bps = float(cfg["bytes_per_sec"])
        self.pps = float(cfg["packets_per_sec"])
        if self.bps <= 0 or self.pps <= 0:
            raise ValueError("rules.high_volume: bytes_per_sec and packets_per_sec must be > 0")
        self.sustain = max(int(cfg["sustain_seconds"]), 1)
        self.directions = tuple(cfg["directions"])
        for d in self.directions:
            if d not in ("out", "in"):
                raise ValueError(f"rules.high_volume.directions: unknown direction {d!r}")
        self.evidence_max = int(cfg["evidence_max"])
        self.top_flows = int(cfg["top_flows"])
        self.high_ratio = float(cfg["severity_high_ratio"])
        self.cur: dict[tuple[str, str], list[int]] = {}          # (host, dir) -> [bytes, packets] this second
        self.cur_flows: dict[tuple[str, str], Counter] = {}       # (host, dir) -> flow id -> bytes
        self.flow_refs: dict[int, Flow] = {}
        self.recent: dict[tuple[str, str], deque] = {}            # last packets per (host, dir)
        self.last_seen: dict[tuple[str, str], float] = {}
        self.streaks: dict[tuple[str, str], _Streak] = {}

    def on_packet(self, rec: PacketRecord, flow: Flow | None) -> list[AlertCandidate]:
        if not rec.is_ip:
            return []
        for direction in self.directions:
            host = rec.src if direction == "out" else rec.dst
            key = (host, direction)
            acc = self.cur.get(key)
            if acc is None:
                acc = self.cur[key] = [0, 0]
                self.cur_flows[key] = Counter()
            acc[0] += rec.length
            acc[1] += 1
            if flow is not None:
                self.cur_flows[key][flow.id] += rec.length
                self.flow_refs[flow.id] = flow
            dq = self.recent.get(key)
            if dq is None:
                dq = self.recent[key] = deque(maxlen=self.evidence_max)
            dq.append(rec)
            self.last_seen[key] = rec.ts
        return []

    def on_second(self, second: int) -> list[AlertCandidate]:
        out = []
        for key in set(self.cur) | set(self.streaks):
            b, p = self.cur.get(key, (0, 0))
            if b < self.bps and p < self.pps:
                self.streaks.pop(key, None)
                continue
            st = self.streaks.get(key)
            if st is None or st.last_second != second - 1:
                st = self.streaks[key] = _Streak(start=second, last_second=second)
            st.last_second = second
            st.length += 1
            st.total_bytes += b
            st.total_pkts += p
            st.peak_bytes = max(st.peak_bytes, b)
            st.peak_pkts = max(st.peak_pkts, p)
            flows = self.cur_flows.get(key)
            if flows:
                st.flow_bytes.update(flows)
                for fid in flows:
                    st.flows[fid] = self.flow_refs[fid]
            if st.length >= self.sustain:
                out.append(self._candidate(key, st, second))
        self.cur.clear()
        self.cur_flows.clear()
        self.flow_refs.clear()
        return out

    def _candidate(self, key, st: _Streak, second: int) -> AlertCandidate:
        host, direction = key
        n = st.length
        avg_b, avg_p = st.total_bytes / n, st.total_pkts / n
        # Report whichever limit was exceeded by the larger factor.
        by_bytes = avg_b / self.bps >= avg_p / self.pps
        verb = "sent" if direction == "out" else "received"
        if by_bytes:
            value, threshold, metric = avg_b, self.bps, "bytes_per_sec"
            rate = f"{human_bytes(avg_b)}/s"
            limit = f"{human_bytes(self.bps)}/s"
        else:
            value, threshold, metric = avg_p, self.pps, "packets_per_sec"
            rate = f"{avg_p:.0f} packets/s"
            limit = f"{self.pps:.0f} packets/s"
        peers = Counter()
        top = []
        for fid, nbytes in st.flow_bytes.most_common():
            f = st.flows[fid]
            peer = f.server_ip if f.client_ip == host else f.client_ip
            peers[peer] += nbytes
            if len(top) < self.top_flows:
                top.append((f, nbytes))
        main_peer = peers.most_common(1)[0][0] if peers else None
        summary = (f"{host} {verb} {rate} for {n} seconds straight "
                   f"(limit is {limit} for {self.sustain} s)")
        reasons = [
            f"The rule: we raise an alert if a machine has {verb} more than {human_bytes(self.bps)}/s or "
            f"{self.pps:.0f} packets/s for {self.sustain} seconds in a row.",
            f"What we saw: about {human_bytes(avg_b)}/s and {avg_p:.0f} packets/s over {n} s, "
            f"peaking at {human_bytes(st.peak_bytes)}/s and {st.peak_pkts} packets/s.",
        ]
        if top:
            reasons.append("Biggest conversations: " + "; ".join(
                f"{f.describe()} [{f.app_proto or f.proto}] {human_bytes(nb)} "
                f"({nb / max(st.total_bytes, 1):.0%})" for f, nb in top) + ".")
        if len(peers) > 1:
            reasons.append(f"It was talking to {len(peers)} machines, mostly "
                           + ", ".join(f"{h} ({human_bytes(v)})" for h, v in peers.most_common(3)) + ".")
        reasons.append("Worth knowing: a big normal download can set this off too, so check the conversations above.")
        src, dst = (host, main_peer) if direction == "out" else (main_peer, host)
        return AlertCandidate(
            rule=self.name, family=self.family, key=key,
            severity=severity_for(value, threshold, self.high_ratio), ts=float(second + 1), src=src, dst=dst,
            value=round(value, 1), threshold=threshold, window=float(n), summary=summary, reasons=reasons,
            details={"metric": metric, "direction": direction, "host": host, "seconds": n,
                     "avg_bytes_per_sec": round(avg_b), "avg_packets_per_sec": round(avg_p, 1),
                     "peak_bytes_per_sec": st.peak_bytes, "peak_packets_per_sec": st.peak_pkts,
                     "peers": len(peers), "top_flows": [{"flow_id": f.id, "flow": f.describe(), "bytes": nb}
                                                        for f, nb in top]},
            evidence=list(self.recent.get(key, ())),
        )

    def housekeeping(self, now: float) -> None:
        for key in [k for k, t in self.last_seen.items() if now - t > 60 and k not in self.streaks]:
            del self.last_seen[key]
            self.recent.pop(key, None)
