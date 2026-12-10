"""The analysis engine: feeds every packet through the pipeline and drives the clock.

Time comes from packet timestamps (so a replayed pcap behaves exactly like the
live capture it came from). Whenever the clock passes a whole second the engine
"ends" that second: closes the rate bucket, lets detectors evaluate per-second
rules, checks SYN timeouts / idle flows, and periodically flushes to SQLite.
In live mode, heartbeats advance the clock when no packets arrive.
"""

from __future__ import annotations

import json
import math
import time
from typing import Callable, Iterable

from .alerts import AlertManager
from .classify import classify
from .detectors import build_detectors, cooldowns
from .flows import FlowEvent, FlowTable
from .packet import PacketRecord, parse_packet
from .rates import RateTracker
from .storage import Storage

# Gaps longer than this (seconds without packets) are skipped instead of filled second by second.
MAX_GAP_FILL = 120
HOUSEKEEPING_INTERVAL = 10.0


class Engine:
    def __init__(self, cfg: dict, storage: Storage | None = None):
        self.cfg = cfg
        self.storage = storage
        pid0 = storage.max_id("packets") if storage else 0
        fid0 = storage.max_id("flows") if storage else 0
        aid0 = storage.max_id("alerts") if storage else 0
        self.flows = FlowTable(cfg["flows"], id_start=fid0 + 1)
        self.rates = RateTracker(cfg["rates"]["history_seconds"])
        self.detectors = build_detectors(cfg)
        self.alerts = AlertManager(storage, cooldowns(cfg), id_start=aid0 + 1)
        self.next_pid = pid0 + 1
        self.snaplen = int(cfg["capture"]["evidence_snaplen"])
        self.payload_snaplen = int(cfg["capture"]["payload_snaplen"])
        self.flush_interval = float(cfg["storage"]["flush_interval"])
        self.current_second: int | None = None
        self._last_flush = None
        self._last_housekeeping = None
        self.packets = 0
        self.bytes = 0
        self.parse_errors = 0
        self.non_ip = 0          # ARP, other L2, or frames scapy could not decode
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self.finished = False

    # ------------------------------------------------------------------ input
    def process_packet(self, pkt) -> PacketRecord | None:
        """Parse a scapy packet and run it through the pipeline."""
        try:
            rec = parse_packet(pkt, self.next_pid, self.snaplen, self.payload_snaplen)
        except Exception:
            self.parse_errors += 1
            return None
        self.next_pid += 1
        self.process_record(rec)
        return rec

    def process_record(self, rec: PacketRecord) -> None:
        self._advance(rec.ts)
        self.packets += 1
        self.bytes += rec.length
        if self.first_ts is None:
            self.first_ts = rec.ts
        if self.last_ts is None or rec.ts > self.last_ts:
            self.last_ts = rec.ts

        if not rec.is_ip:
            self.non_ip += 1
        flow, events = self.flows.process(rec)
        if flow is not None:
            rec.flow_id = flow.id
            classify(flow, rec)
        self.rates.add_packet(rec, flow)
        candidates = []
        for d in self.detectors:
            found = d.on_packet(rec, flow)
            if found:
                candidates.extend(found)
        self._dispatch(events, candidates)
        if self.storage is not None:
            self.storage.add_packet(rec)
        if candidates:
            self.alerts.process(candidates)

    def heartbeat(self, now: float | None = None) -> None:
        """Advance the clock without a packet (live capture with no traffic)."""
        self._advance(time.time() if now is None else now)

    # ------------------------------------------------------------------ clock
    def _dispatch(self, events: list[FlowEvent], candidates: list) -> None:
        for ev in events:
            if ev.kind == "attempt":
                self.rates.add_new_flow(ev.ts)
            for d in self.detectors:
                found = d.on_flow_event(ev)
                if found:
                    candidates.extend(found)

    def _advance(self, now: float) -> None:
        sec = math.floor(now)
        if self.current_second is None:
            self.current_second = sec
            self._last_flush = self._last_housekeeping = float(sec)
            return
        if sec <= self.current_second:
            return
        if sec - self.current_second > MAX_GAP_FILL:
            self._end_second(self.current_second)
            self.current_second = sec - 1
        while self.current_second < sec:
            self._end_second(self.current_second)
            self.current_second += 1

    def _end_second(self, second: int) -> None:
        now = float(second + 1)
        bucket = self.rates.close_second(second)
        if self.storage is not None:
            self.storage.write_second(bucket)
        candidates = []
        for d in self.detectors:
            found = d.on_second(second)
            if found:
                candidates.extend(found)
        self._dispatch(self.flows.tick(now), candidates)
        if candidates:
            self.alerts.process(candidates)
        if now - self._last_housekeeping >= HOUSEKEEPING_INTERVAL:
            self._last_housekeeping = now
            for d in self.detectors:
                d.housekeeping(now)
            self.alerts.expire(now)
        if now - self._last_flush >= self.flush_interval:
            self._last_flush = now
            changed = self.flows.pop_dirty()      # always drained, so in-memory runs do not grow forever
            if self.storage is not None:
                self.storage.write_flows(changed)
                self.storage.flush()

    def finish(self) -> None:
        """End of input: close the last second, resolve pending SYNs, write every flow."""
        if self.finished:
            return
        self.finished = True
        if self.current_second is None:
            return
        self._end_second(self.current_second)
        candidates = []
        self._dispatch(self.flows.drain(self.last_ts if self.last_ts is not None else self.current_second),
                       candidates)
        if candidates:
            self.alerts.process(candidates)
        changed = self.flows.pop_dirty()
        if self.storage is not None:
            self.storage.write_flows(changed)
            self.storage.flush()
            self.storage.set_meta(packets=self.packets, bytes=self.bytes, parse_errors=self.parse_errors,
                                  non_ip=self.non_ip,
                                  first_ts=self.first_ts, last_ts=self.last_ts,
                                  flows=self.flows.total_flows, alerts=len(self.alerts.all_alerts))

    # ------------------------------------------------------------------ live view
    def snapshot(self) -> dict:
        return {
            "packets": self.packets, "bytes": self.bytes, "parse_errors": self.parse_errors, "non_ip": self.non_ip,
            "first_ts": self.first_ts, "last_ts": self.last_ts,
            "active_flows": len(self.flows), "total_flows": self.flows.total_flows,
            "rates": self.rates.snapshot(),
            "recent_alerts": [a.to_dict() for a in self.alerts.all_alerts[-20:]],
        }


def run(source: Iterable, engine: Engine, duration: float | None = None, stop=None,
        on_status: Callable[[Engine], None] | None = None, status_every: float = 5.0) -> Engine:
    """Drive `engine` from a capture source until it ends, `duration` passes, `stop` is set, or Ctrl+C."""
    started = time.monotonic()
    last_status = started
    live = getattr(source, "live", False)
    if engine.storage is not None:
        engine.storage.set_meta(source=getattr(source, "description", str(source)), live=live,
                                started_at=time.time(), config=json.dumps(engine.cfg))
    try:
        for item in source:
            if item is None:
                if live:
                    engine.heartbeat()
            else:
                engine.process_packet(item)
            t = time.monotonic()
            if on_status is not None and t - last_status >= status_every:
                last_status = t
                on_status(engine)
            if duration is not None and t - started >= duration:
                break
            if stop is not None and stop.is_set():
                break
    except KeyboardInterrupt:
        pass
    finally:
        close = getattr(source, "close", None)
        if close is not None:
            close()
        engine.finish()
    return engine
