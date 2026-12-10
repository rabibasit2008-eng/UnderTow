"""Flow table: groups packets into bidirectional flows and tracks TCP connection state.

A flow is identified by (protocol, endpoint A, endpoint B) with the endpoints sorted,
so both directions of a conversation land in the same flow. The *client* is the side
that started it (the SYN sender for TCP).

The table emits FlowEvents that the detectors consume:
  attempt      - a new connection attempt (TCP SYN, or a new UDP flow)
  established  - a TCP handshake completed (SYN-ACK seen)
  failed       - an attempt failed: refused (RST), no answer (timeout) or ICMP unreachable
  ended        - the flow was removed from the table (closed, failed or idle)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .packet import ACK, FIN, RST, SYN, PacketRecord

TERMINAL_STATES = frozenset({"CLOSED", "RESET", "REJECTED", "TIMEOUT"})

# Ports treated as "server side" when guessing who started a flow we did not see begin.
SERVICE_PORTS = frozenset({
    53, 67, 68, 80, 123, 137, 138, 139, 161, 443, 445, 853, 1883, 1900, 3306, 3389, 5060,
    5353, 5355, 5432, 6379, 8000, 8080, 8443, 8883, 27017,
})


def _is_service_port(port: int | None) -> bool:
    return port is not None and (port < 1024 or port in SERVICE_PORTS)


@dataclass(slots=True)
class Flow:
    id: int
    key: tuple
    proto: str
    client_ip: str
    client_port: int | None
    server_ip: str
    server_port: int | None
    first_ts: float
    last_ts: float
    orientation: str                      # how the client side was decided: syn, synack, ports, first-packet
    state: str = "ACTIVE"
    pkts_c2s: int = 0
    pkts_s2c: int = 0
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    payload_pkts: int = 0                 # packets carrying payload (classifier stops looking after a few)
    syn_seq: int | None = None
    syn_ts: float | None = None
    syn_count: int = 0
    synack_count: int = 0
    rst_count: int = 0
    fin_c2s: bool = False
    fin_s2c: bool = False
    handshake_rtt: float | None = None
    failure_reason: str | None = None
    app_proto: str | None = None
    app_method: str | None = None         # payload, port, or none
    app_reason: str | None = None
    closed: bool = False                  # removed from the table
    evidence: list = field(default_factory=list)

    @property
    def packets(self) -> int:
        return self.pkts_c2s + self.pkts_s2c

    @property
    def bytes(self) -> int:
        return self.bytes_c2s + self.bytes_s2c

    def is_from_client(self, rec: PacketRecord) -> bool:
        return rec.src == self.client_ip and rec.sport == self.client_port

    def describe(self) -> str:
        c = f"{self.client_ip}:{self.client_port}" if self.client_port is not None else self.client_ip
        s = f"{self.server_ip}:{self.server_port}" if self.server_port is not None else self.server_ip
        return f"{self.proto} {c} -> {s}"


@dataclass(slots=True)
class FlowEvent:
    kind: str                 # attempt, established, failed, ended
    flow: Flow
    ts: float
    packets: list             # evidence PacketRecords
    reason: str | None = None


def flow_key(proto: str, src: str, sport: int | None, dst: str, dport: int | None) -> tuple:
    a = (src, sport if sport is not None else 0)
    b = (dst, dport if dport is not None else 0)
    return (proto,) + ((a, b) if a <= b else (b, a))


class FlowTable:
    def __init__(self, cfg: dict, id_start: int = 1):
        self.cfg = cfg
        self.flows: dict[tuple, Flow] = {}
        self.pending_syn: dict[int, Flow] = {}     # flow id -> flow waiting for SYN-ACK
        self.dirty: dict[int, Flow] = {}
        self.next_id = id_start
        self.total_flows = 0
        self._last_expiry_check: float | None = None
        self._max_evidence = int(cfg["evidence_packets_per_flow"])

    # ------------------------------------------------------------------ helpers
    def _new_flow(self, rec: PacketRecord, key: tuple) -> Flow:
        if rec.proto == "TCP" and rec.has(SYN) and not rec.has(ACK):
            client_is_src, how = True, "syn"
        elif rec.proto == "TCP" and rec.has(SYN) and rec.has(ACK):
            client_is_src, how = False, "synack"
        elif _is_service_port(rec.dport) and not _is_service_port(rec.sport):
            client_is_src, how = True, "ports"
        elif _is_service_port(rec.sport) and not _is_service_port(rec.dport):
            client_is_src, how = False, "ports"
        else:
            client_is_src, how = True, "first-packet"
        if client_is_src:
            c, cp, s, sp = rec.src, rec.sport, rec.dst, rec.dport
        else:
            c, cp, s, sp = rec.dst, rec.dport, rec.src, rec.sport
        flow = Flow(id=self.next_id, key=key, proto=rec.proto, client_ip=c, client_port=cp,
                    server_ip=s, server_port=sp, first_ts=rec.ts, last_ts=rec.ts, orientation=how)
        self.next_id += 1
        self.total_flows += 1
        self.flows[key] = flow
        return flow

    def _retire(self, flow: Flow, ts: float, events: list) -> None:
        if self.flows.get(flow.key) is flow:
            del self.flows[flow.key]
        self.pending_syn.pop(flow.id, None)
        flow.closed = True
        self.dirty[flow.id] = flow
        events.append(FlowEvent("ended", flow, ts, [], flow.state))

    def _keep_evidence(self, flow: Flow, rec: PacketRecord, force: bool = False) -> None:
        """Keep the first few packets of a flow; `force` also keeps a later decisive packet (e.g. the RST)."""
        if any(r is rec for r in flow.evidence):
            return
        if force or len(flow.evidence) < self._max_evidence:
            flow.evidence.append(rec)

    def _fail(self, flow: Flow, ts: float, reason: str, events: list) -> None:
        flow.state = "REJECTED" if reason != "timeout" else "TIMEOUT"
        flow.failure_reason = reason
        self.pending_syn.pop(flow.id, None)
        self.dirty[flow.id] = flow
        events.append(FlowEvent("failed", flow, ts, list(flow.evidence), reason))

    # ------------------------------------------------------------------ main entry
    def process(self, rec: PacketRecord) -> tuple[Flow | None, list[FlowEvent]]:
        """Account one IP packet. Returns its flow and any events it caused."""
        if not rec.is_ip:
            return None, []
        events: list[FlowEvent] = []
        key = flow_key(rec.proto, rec.src, rec.sport, rec.dst, rec.dport)
        flow = self.flows.get(key)
        is_tcp = rec.proto == "TCP"
        pure_syn = is_tcp and rec.has(SYN) and not rec.has(ACK)

        # A new SYN on a finished flow (same ports reused) starts a new connection,
        # unless it is a retransmission of the original SYN (same sequence number).
        if flow is not None and pure_syn and flow.state in TERMINAL_STATES:
            if not (flow.is_from_client(rec) and rec.seq == flow.syn_seq):
                self._retire(flow, rec.ts, events)
                flow = None

        created = flow is None
        if created:
            flow = self._new_flow(rec, key)
            if pure_syn:
                flow.state = "SYN_SENT"
                flow.syn_seq, flow.syn_ts = rec.seq, rec.ts
                self.pending_syn[flow.id] = flow
            elif is_tcp:
                flow.state = "ESTABLISHED" if rec.has(SYN) else "MIDSTREAM"

        from_client = flow.is_from_client(rec)
        if from_client:
            flow.pkts_c2s += 1
            flow.bytes_c2s += rec.length
        else:
            flow.pkts_s2c += 1
            flow.bytes_s2c += rec.length
        if rec.ts > flow.last_ts:
            flow.last_ts = rec.ts
        if rec.payload_len:
            flow.payload_pkts += 1
        self._keep_evidence(flow, rec)
        self.dirty[flow.id] = flow

        # Only count it as an attempt when the packet that created the flow came from the client:
        # a flow first seen through a server reply was started before we were watching.
        if created and from_client:
            if pure_syn or (rec.proto == "UDP" and self.cfg["udp_flows_are_attempts"]):
                events.append(FlowEvent("attempt", flow, rec.ts, [rec]))

        if is_tcp:
            self._tcp_transition(flow, rec, from_client, events)
        elif rec.icmp_inner is not None and rec.icmp_type is not None:
            self._icmp_error(rec, events)
        return flow, events

    def _tcp_transition(self, flow: Flow, rec: PacketRecord, from_client: bool, events: list) -> None:
        syn, ack, rst, fin = rec.has(SYN), rec.has(ACK), rec.has(RST), rec.has(FIN)
        if syn and not ack and from_client:
            flow.syn_count += 1
        if syn and ack and not from_client:
            flow.synack_count += 1
            if flow.state in ("SYN_SENT", "TIMEOUT"):
                flow.state = "ESTABLISHED"
                self.pending_syn.pop(flow.id, None)
                if flow.syn_ts is not None:
                    flow.handshake_rtt = rec.ts - flow.syn_ts
                events.append(FlowEvent("established", flow, rec.ts, [rec]))
        if rst:
            flow.rst_count += 1
            if flow.state == "SYN_SENT" and not from_client:
                self._keep_evidence(flow, rec, force=True)
                self._fail(flow, rec.ts, "refused", events)
            elif flow.state not in TERMINAL_STATES:
                flow.state = "RESET"
                self.pending_syn.pop(flow.id, None)
        if fin:
            if from_client:
                flow.fin_c2s = True
            else:
                flow.fin_s2c = True
            if flow.state in ("ESTABLISHED", "MIDSTREAM", "CLOSING"):
                flow.state = "CLOSED" if (flow.fin_c2s and flow.fin_s2c) else "CLOSING"

    def _icmp_error(self, rec: PacketRecord, events: list) -> None:
        # Destination unreachable: ICMP type 3, ICMPv6 type 1.
        unreachable = (rec.proto == "ICMP" and rec.icmp_type == 3) or (rec.proto == "ICMPv6" and rec.icmp_type == 1)
        if not unreachable:
            return
        proto, src, sport, dst, dport = rec.icmp_inner
        flow = self.flows.get(flow_key(proto, src, sport, dst, dport))
        if flow is None or flow.client_ip != src or flow.client_port != sport:
            return
        if (proto == "TCP" and flow.state == "SYN_SENT") or (proto == "UDP" and flow.state == "ACTIVE"
                                                             and flow.pkts_s2c == 0):
            self._keep_evidence(flow, rec, force=True)
            self._fail(flow, rec.ts, "icmp-unreachable", events)

    # ------------------------------------------------------------------ time-driven work
    def tick(self, now: float) -> list[FlowEvent]:
        events: list[FlowEvent] = []
        timeout = self.cfg["syn_timeout"]
        if self.pending_syn:
            for flow in list(self.pending_syn.values()):
                if now - flow.syn_ts >= timeout:
                    self._fail(flow, now, "timeout", events)
        interval = self.cfg["expiry_check_interval"]
        if self._last_expiry_check is None:
            self._last_expiry_check = now
        elif now - self._last_expiry_check >= interval:
            self._last_expiry_check = now
            self._expire(now, events)
        return events

    def _expire(self, now: float, events: list) -> None:
        linger = self.cfg["terminal_linger"]
        idle = {"TCP": self.cfg["tcp_idle_timeout"], "UDP": self.cfg["udp_idle_timeout"]}
        other = self.cfg["other_idle_timeout"]
        for flow in list(self.flows.values()):
            age = now - flow.last_ts
            if flow.state in TERMINAL_STATES:
                if age >= linger:
                    self._retire(flow, now, events)
            elif flow.state == "SYN_SENT":
                continue  # resolved by the SYN timeout
            elif age >= idle.get(flow.proto, other):
                self._retire(flow, now, events)

    def drain(self, now: float) -> list[FlowEvent]:
        """End of capture: resolve outstanding SYNs as timeouts, then retire every flow."""
        events = []
        for flow in list(self.pending_syn.values()):
            self._fail(flow, max(now, flow.syn_ts + self.cfg["syn_timeout"]), "timeout", events)
        for flow in list(self.flows.values()):
            self._retire(flow, now, events)
        return events

    def pop_dirty(self) -> list[Flow]:
        flows = list(self.dirty.values())
        self.dirty.clear()
        return flows

    def __len__(self) -> int:
        return len(self.flows)
