"""SQLite storage. The engine writes through this class; readers (UI, evaluation)
use analyzer.queries with their own connection. WAL mode lets both run at once.
"""

from __future__ import annotations

import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    flow_id INTEGER,
    src TEXT, dst TEXT, sport INTEGER, dport INTEGER,
    proto TEXT, length INTEGER, flags TEXT, info TEXT
);
CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
CREATE INDEX IF NOT EXISTS idx_packets_flow ON packets(flow_id);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY,
    proto TEXT,
    client_ip TEXT, client_port INTEGER, server_ip TEXT, server_port INTEGER,
    first_ts REAL, last_ts REAL,
    pkts_c2s INTEGER, pkts_s2c INTEGER, bytes_c2s INTEGER, bytes_s2c INTEGER,
    state TEXT, failure_reason TEXT,
    app_proto TEXT, app_method TEXT, app_reason TEXT,
    syn_count INTEGER, synack_count INTEGER, rst_count INTEGER,
    handshake_rtt REAL, orientation TEXT, closed INTEGER
);
CREATE INDEX IF NOT EXISTS idx_flows_last ON flows(last_ts);
CREATE INDEX IF NOT EXISTS idx_flows_client ON flows(client_ip);
CREATE INDEX IF NOT EXISTS idx_flows_server ON flows(server_ip);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    rule TEXT, family TEXT, severity TEXT,
    src TEXT, dst TEXT,
    first_ts REAL, last_ts REAL,
    value REAL, threshold REAL, window_sec REAL,
    summary TEXT, reasons TEXT, details TEXT,
    hits INTEGER, evidence_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_first ON alerts(first_ts);
CREATE TABLE IF NOT EXISTS alert_evidence (
    alert_id INTEGER NOT NULL,
    packet_id INTEGER NOT NULL,
    ts REAL, l2 TEXT, length INTEGER, raw BLOB, info TEXT,
    PRIMARY KEY (alert_id, packet_id)
);
CREATE TABLE IF NOT EXISTS timeseries (
    second INTEGER PRIMARY KEY,
    packets INTEGER, bytes INTEGER, new_flows INTEGER,
    tcp_packets INTEGER, udp_packets INTEGER, icmp_packets INTEGER, other_packets INTEGER,
    tcp_bytes INTEGER, udp_bytes INTEGER, icmp_bytes INTEGER, other_bytes INTEGER
);
"""

_FLOW_COLS = ("id", "proto", "client_ip", "client_port", "server_ip", "server_port", "first_ts", "last_ts",
              "pkts_c2s", "pkts_s2c", "bytes_c2s", "bytes_s2c", "state", "failure_reason", "app_proto",
              "app_method", "app_reason", "syn_count", "synack_count", "rst_count", "handshake_rtt",
              "orientation", "closed")


class Storage:
    def __init__(self, path: str, store_packets: bool = True, packet_batch: int = 5000):
        self.path = path
        self.conn = sqlite3.connect(path)
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.store_packets = store_packets
        self.packet_batch = packet_batch
        self._packets: list[tuple] = []
        self._flow_sql = (f"INSERT OR REPLACE INTO flows ({', '.join(_FLOW_COLS)}) "
                          f"VALUES ({', '.join('?' for _ in _FLOW_COLS)})")

    # ------------------------------------------------------------------ ids (for appending to an existing DB)
    def max_id(self, table: str) -> int:
        if table not in ("packets", "flows", "alerts"):
            raise ValueError(table)
        row = self.conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}").fetchone()
        return int(row[0])

    def is_empty(self) -> bool:
        return all(self.max_id(t) == 0 for t in ("packets", "flows", "alerts"))

    # ------------------------------------------------------------------ meta
    def set_meta(self, **items) -> None:
        self.conn.executemany("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                              [(k, v if isinstance(v, str) else json.dumps(v)) for k, v in items.items()])
        self.conn.commit()

    # ------------------------------------------------------------------ writes
    def add_packet(self, rec) -> None:
        if not self.store_packets:
            return
        self._packets.append((rec.id, rec.ts, rec.flow_id, rec.src, rec.dst, rec.sport, rec.dport, rec.proto,
                              rec.length, rec.flags, rec.info()))
        if len(self._packets) >= self.packet_batch:
            self._write_packets()

    def _write_packets(self) -> None:
        if self._packets:
            self.conn.executemany("INSERT OR REPLACE INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?)", self._packets)
            self._packets.clear()

    def write_flows(self, flows) -> None:
        if not flows:
            return
        self.conn.executemany(self._flow_sql, [
            (f.id, f.proto, f.client_ip, f.client_port, f.server_ip, f.server_port, f.first_ts, f.last_ts,
             f.pkts_c2s, f.pkts_s2c, f.bytes_c2s, f.bytes_s2c, f.state, f.failure_reason, f.app_proto,
             f.app_method, f.app_reason, f.syn_count, f.synack_count, f.rst_count, f.handshake_rtt,
             f.orientation, int(f.closed)) for f in flows])

    def write_second(self, b) -> None:
        pp, pb = b.proto_packets, b.proto_bytes
        self.conn.execute(
            "INSERT OR REPLACE INTO timeseries VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (b.second, b.packets, b.bytes, b.new_flows, pp["TCP"], pp["UDP"], pp["ICMP"], pp["OTHER"],
             pb["TCP"], pb["UDP"], pb["ICMP"], pb["OTHER"]))

    def insert_alert(self, a) -> None:
        self.conn.execute(
            "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a.id, a.rule, a.family, a.severity, a.src, a.dst, a.first_ts, a.last_ts, a.value, a.threshold,
             a.window, a.summary, json.dumps(a.reasons), json.dumps(a.details, default=str), a.hits,
             len(a.evidence_ids)))
        self.conn.commit()

    def update_alert(self, a) -> None:
        self.conn.execute(
            "UPDATE alerts SET severity=?, src=?, dst=?, last_ts=?, value=?, window_sec=?, summary=?, reasons=?, "
            "details=?, hits=?, evidence_count=? WHERE id=?",
            (a.severity, a.src, a.dst, a.last_ts, a.value, a.window, a.summary, json.dumps(a.reasons),
             json.dumps(a.details, default=str), a.hits, len(a.evidence_ids), a.id))

    def add_evidence(self, alert_id: int, records) -> None:
        if records:
            self.conn.executemany(
                "INSERT OR IGNORE INTO alert_evidence VALUES (?,?,?,?,?,?,?)",
                [(alert_id, r.id, r.ts, r.l2, r.length, r.raw, r.info()) for r in records])

    def flush(self) -> None:
        self._write_packets()
        self.conn.commit()

    def close(self) -> None:
        self.flush()
        self.set_meta(closed_at=time.time())
        self.conn.close()
