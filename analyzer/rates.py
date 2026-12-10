"""Traffic rates in one-second buckets: totals, per protocol, per host.

The engine closes a bucket when the clock passes the end of its second; closed
buckets are kept for `history_seconds` (for live views) and written to the
`timeseries` table.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from .flows import Flow
from .packet import PacketRecord

PROTO_GROUPS = ("TCP", "UDP", "ICMP", "OTHER")


def proto_group(proto: str) -> str:
    if proto in ("TCP", "UDP"):
        return proto
    if proto in ("ICMP", "ICMPv6"):
        return "ICMP"
    return "OTHER"


@dataclass(slots=True)
class SecondBucket:
    second: int
    packets: int = 0
    bytes: int = 0
    new_flows: int = 0
    proto_packets: Counter = field(default_factory=Counter)
    proto_bytes: Counter = field(default_factory=Counter)
    app_bytes: Counter = field(default_factory=Counter)
    host_out: Counter = field(default_factory=Counter)   # bytes sent per host
    host_in: Counter = field(default_factory=Counter)    # bytes received per host


class RateTracker:
    def __init__(self, history_seconds: int = 600):
        self.history: deque[SecondBucket] = deque(maxlen=int(history_seconds))
        self.current: SecondBucket | None = None

    def _bucket(self, second: int) -> SecondBucket:
        if self.current is None:
            self.current = SecondBucket(second)
        return self.current

    def add_packet(self, rec: PacketRecord, flow: Flow | None) -> None:
        # Slightly out-of-order packets are counted in the open bucket.
        b = self._bucket(int(rec.ts))
        b.packets += 1
        b.bytes += rec.length
        g = proto_group(rec.proto)
        b.proto_packets[g] += 1
        b.proto_bytes[g] += rec.length
        if flow is not None and flow.app_proto:
            b.app_bytes[flow.app_proto] += rec.length
        if rec.is_ip:
            b.host_out[rec.src] += rec.length
            b.host_in[rec.dst] += rec.length

    def add_new_flow(self, ts: float) -> None:
        self._bucket(int(ts)).new_flows += 1

    def close_second(self, second: int) -> SecondBucket:
        """Close the bucket for `second` (an empty one if nothing arrived) and open the next."""
        if self.current is not None and self.current.second <= second:
            bucket = self.current
            bucket.second = second
        else:
            bucket = SecondBucket(second)
        self.history.append(bucket)
        self.current = SecondBucket(second + 1)
        return bucket

    # ------------------------------------------------------------------ live view helpers
    def snapshot(self, window: int = 60, top_n: int = 5) -> dict:
        recent = list(self.history)[-window:]
        series = [{"second": b.second, "packets": b.packets, "bytes": b.bytes, "new_flows": b.new_flows}
                  for b in recent]
        proto = Counter()
        app = Counter()
        out = Counter()
        inn = Counter()
        for b in recent:
            proto.update(b.proto_bytes)
            app.update(b.app_bytes)
        for b in recent[-10:]:
            out.update(b.host_out)
            inn.update(b.host_in)
        span = max(len(recent), 1)
        last10 = max(min(len(recent), 10), 1)
        return {
            "series": series,
            "avg_pps": sum(b.packets for b in recent) / span,
            "avg_bps": sum(b.bytes for b in recent) * 8 / span,
            "protocol_bytes": dict(proto),
            "app_bytes": dict(app.most_common(10)),
            "top_senders": [{"host": h, "bytes_per_sec": v / last10} for h, v in out.most_common(top_n)],
            "top_receivers": [{"host": h, "bytes_per_sec": v / last10} for h, v in inn.most_common(top_n)],
        }
