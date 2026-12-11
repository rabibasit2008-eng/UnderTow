"""Read-only queries over a results database. This is the API the UI will use."""

from __future__ import annotations

import json
import sqlite3


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _rows(cur) -> list[dict]:
    return [dict(r) for r in cur.fetchall()]


def _alert_row(row: dict) -> dict:
    row["reasons"] = json.loads(row["reasons"]) if row.get("reasons") else []
    row["details"] = json.loads(row["details"]) if row.get("details") else {}
    return row


def meta(conn) -> dict:
    out = {}
    for r in conn.execute("SELECT key, value FROM meta"):
        try:
            out[r["key"]] = json.loads(r["value"])
        except (json.JSONDecodeError, TypeError):
            out[r["key"]] = r["value"]
    return out


def capture_range(conn) -> tuple[float | None, float | None]:
    row = conn.execute("SELECT MIN(first_ts), MAX(last_ts) FROM flows").fetchone()
    lo, hi = row[0], row[1]
    m = meta(conn)
    if isinstance(m.get("first_ts"), (int, float)):
        lo = m["first_ts"] if lo is None else min(lo, m["first_ts"])
    if isinstance(m.get("last_ts"), (int, float)):
        hi = m["last_ts"] if hi is None else max(hi, m["last_ts"])
    return lo, hi


def overview(conn, top_n: int = 10) -> dict:
    totals = dict(conn.execute(
        "SELECT COUNT(*) AS flows, COALESCE(SUM(pkts_c2s + pkts_s2c), 0) AS packets, "
        "COALESCE(SUM(bytes_c2s + bytes_s2c), 0) AS bytes FROM flows").fetchone())
    lo, hi = capture_range(conn)
    alerts_by_rule = {r["rule"]: r["n"] for r in conn.execute(
        "SELECT rule, COUNT(*) AS n FROM alerts GROUP BY rule")}
    protocols = _rows(conn.execute(
        "SELECT app_proto, COUNT(*) AS flows, SUM(bytes_c2s + bytes_s2c) AS bytes FROM flows "
        "GROUP BY app_proto ORDER BY bytes DESC"))
    talkers = _rows(conn.execute(
        "SELECT host, SUM(sent) AS bytes_sent, SUM(recv) AS bytes_received FROM ("
        " SELECT client_ip AS host, bytes_c2s AS sent, bytes_s2c AS recv FROM flows"
        " UNION ALL SELECT server_ip, bytes_s2c, bytes_c2s FROM flows)"
        " GROUP BY host ORDER BY bytes_sent + bytes_received DESC LIMIT ?", (top_n,)))
    states = {r["state"]: r["n"] for r in conn.execute("SELECT state, COUNT(*) AS n FROM flows GROUP BY state")}
    return {**totals, "start": lo, "end": hi, "duration": (hi - lo) if lo is not None and hi is not None else 0,
            "alerts_by_rule": alerts_by_rule, "protocols": protocols, "top_talkers": talkers,
            "flow_states": states}


def timeseries(conn, since: int | None = None, limit: int = 3600) -> list[dict]:
    if since is None:
        return list(reversed(_rows(conn.execute(
            "SELECT * FROM timeseries ORDER BY second DESC LIMIT ?", (limit,)))))
    return _rows(conn.execute("SELECT * FROM timeseries WHERE second >= ? ORDER BY second LIMIT ?",
                              (since, limit)))


FLOW_ORDERS = {"last_ts": "last_ts DESC", "bytes": "(bytes_c2s + bytes_s2c) DESC",
               "packets": "(pkts_c2s + pkts_s2c) DESC", "first_ts": "first_ts"}


def _flow_filter(host, app, state, since) -> tuple[str, list]:
    where, args = [], []
    if host:
        where.append("(client_ip = ? OR server_ip = ?)")
        args += [host, host]
    if app:
        where.append("app_proto = ?")
        args.append(app)
    if state:
        where.append("state = ?")
        args.append(state)
    if since is not None:
        where.append("last_ts >= ?")
        args.append(since)
    return (" WHERE " + " AND ".join(where) if where else ""), args


def flows(conn, host: str | None = None, app: str | None = None, state: str | None = None,
          since: float | None = None, order: str = "last_ts", limit: int = 200, offset: int = 0) -> list[dict]:
    order_by = FLOW_ORDERS.get(order)
    if order_by is None:
        raise ValueError(f"unknown order {order!r} (allowed: {', '.join(FLOW_ORDERS)})")
    where, args = _flow_filter(host, app, state, since)
    sql = f"SELECT * FROM flows{where} ORDER BY {order_by}, id LIMIT ? OFFSET ?"
    return _rows(conn.execute(sql, args + [limit, offset]))


def count_flows(conn, host: str | None = None, app: str | None = None, state: str | None = None,
                since: float | None = None) -> int:
    where, args = _flow_filter(host, app, state, since)
    return int(conn.execute(f"SELECT COUNT(*) FROM flows{where}", args).fetchone()[0])


def flow(conn, flow_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
    return dict(row) if row is not None else None


def flow_packets(conn, flow_id: int, limit: int = 500) -> list[dict]:
    return _rows(conn.execute("SELECT * FROM packets WHERE flow_id = ? ORDER BY ts, id LIMIT ?", (flow_id, limit)))


def alerts(conn, rule: str | None = None, family: str | None = None, since: float | None = None,
           limit: int = 500) -> list[dict]:
    where, args = [], []
    if rule:
        where.append("rule = ?")
        args.append(rule)
    if family:
        where.append("family = ?")
        args.append(family)
    if since is not None:
        where.append("last_ts >= ?")
        args.append(since)
    sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY first_ts, id LIMIT ?"
    return [_alert_row(r) for r in _rows(conn.execute(sql, args + [limit]))]


def alert_detail(conn, alert_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        return None
    out = _alert_row(dict(row))
    out["evidence"] = _rows(conn.execute(
        "SELECT packet_id, ts, length, info FROM alert_evidence WHERE alert_id = ? ORDER BY ts, packet_id",
        (alert_id,)))
    return out


def export_evidence_pcap(conn, alert_id: int, out_path: str) -> int:
    """Write an alert's evidence packets to a pcap file (open it in Wireshark). Returns the packet count."""
    import scapy.layers.all as scapy_layers
    from scapy.packet import Raw
    from scapy.utils import PcapWriter

    rows = conn.execute("SELECT ts, l2, length, raw FROM alert_evidence WHERE alert_id = ? ORDER BY ts, packet_id",
                        (alert_id,)).fetchall()
    if not rows:
        return 0
    with PcapWriter(out_path, sync=True) as writer:
        for r in rows:
            cls = getattr(scapy_layers, r["l2"], None) or Raw
            try:
                pkt = cls(r["raw"])
            except Exception:
                pkt = Raw(r["raw"])
            pkt.time = r["ts"]
            pkt.wirelen = r["length"]
            writer.write(pkt)
    return len(rows)


# ---------------------------------------------------------------------------- two hosts
_PAIR_FLOWS = "((client_ip = ? AND server_ip = ?) OR (client_ip = ? AND server_ip = ?))"


def peers(conn, host: str, limit: int = 50) -> list[dict]:
    """Hosts that exchanged traffic with `host`, busiest first."""
    return _rows(conn.execute(
        "SELECT peer, COUNT(*) AS flows, SUM(bytes) AS bytes, SUM(packets) AS packets FROM ("
        " SELECT server_ip AS peer, bytes_c2s + bytes_s2c AS bytes, pkts_c2s + pkts_s2c AS packets"
        "   FROM flows WHERE client_ip = ?"
        " UNION ALL SELECT client_ip, bytes_c2s + bytes_s2c, pkts_c2s + pkts_s2c FROM flows WHERE server_ip = ?)"
        " WHERE peer IS NOT NULL AND peer != ? GROUP BY peer ORDER BY bytes DESC, peer LIMIT ?",
        (host, host, host, limit)))


def pair(conn, a: str, b: str, flow_limit: int = 500, series_limit: int = 86400) -> dict:
    """Everything that passed between hosts `a` and `b`, split by direction (a->b and b->a)."""
    args = (a, b, b, a)
    # Direction totals come from the flow table, which is complete even when packets are not stored.
    tot = dict(conn.execute(
        "SELECT COUNT(*) AS flows, MIN(first_ts) AS first_ts, MAX(last_ts) AS last_ts,"
        " COALESCE(SUM(CASE WHEN client_ip = ? THEN bytes_c2s ELSE bytes_s2c END), 0) AS bytes_ab,"
        " COALESCE(SUM(CASE WHEN client_ip = ? THEN bytes_s2c ELSE bytes_c2s END), 0) AS bytes_ba,"
        " COALESCE(SUM(CASE WHEN client_ip = ? THEN pkts_c2s ELSE pkts_s2c END), 0) AS packets_ab,"
        " COALESCE(SUM(CASE WHEN client_ip = ? THEN pkts_s2c ELSE pkts_c2s END), 0) AS packets_ba,"
        " COALESCE(SUM(client_ip = ?), 0) AS started_by_a, COALESCE(SUM(client_ip = ?), 0) AS started_by_b"
        f" FROM flows WHERE {_PAIR_FLOWS}", (a, a, a, a, a, b) + args).fetchone())
    states = {r["state"]: r["n"] for r in conn.execute(
        f"SELECT state, COUNT(*) AS n FROM flows WHERE {_PAIR_FLOWS} GROUP BY state ORDER BY n DESC", args)}
    protocols = _rows(conn.execute(
        "SELECT COALESCE(app_proto, proto) AS app_proto, COUNT(*) AS flows, SUM(bytes_c2s + bytes_s2c) AS bytes"
        f" FROM flows WHERE {_PAIR_FLOWS} GROUP BY 1 ORDER BY bytes DESC, flows DESC", args))
    ports = _rows(conn.execute(
        "SELECT server_ip AS host, server_port AS port, proto, COUNT(*) AS flows,"
        " SUM(bytes_c2s + bytes_s2c) AS bytes, SUM(state IN ('REJECTED', 'TIMEOUT', 'RESET')) AS failed"
        f" FROM flows WHERE {_PAIR_FLOWS} AND server_port IS NOT NULL"
        " GROUP BY server_ip, server_port, proto ORDER BY flows DESC, bytes DESC LIMIT 30", args))
    # Per-second traffic in each direction, from the stored packets.
    series: dict[int, dict] = {}
    for r in conn.execute(
            "SELECT CAST(ts AS INTEGER) AS second, src = ? AS ab, COUNT(*) AS packets, SUM(length) AS bytes"
            " FROM packets WHERE (src = ? AND dst = ?) OR (src = ? AND dst = ?)"
            " GROUP BY 1, 2 ORDER BY 1 LIMIT ?", (a,) + args + (series_limit * 2,)):
        row = series.setdefault(r["second"], {"second": r["second"], "packets_ab": 0, "packets_ba": 0,
                                              "bytes_ab": 0, "bytes_ba": 0})
        side = "ab" if r["ab"] else "ba"
        row[f"packets_{side}"], row[f"bytes_{side}"] = r["packets"], r["bytes"] or 0
    # Alerts naming both hosts, plus alerts raised by one of them with no single target
    # (a scan across several hosts, a statistical anomaly) that may include the other.
    alert_rows = [_alert_row(r) for r in _rows(conn.execute(
        "SELECT * FROM alerts WHERE (src = ? AND dst = ?) OR (src = ? AND dst = ?)"
        " OR (dst IS NULL AND src IN (?, ?)) ORDER BY first_ts, id", args + (a, b)))]
    for r in alert_rows:
        r["direct"] = r["dst"] is not None
    flows_rows = _rows(conn.execute(
        f"SELECT * FROM flows WHERE {_PAIR_FLOWS} ORDER BY first_ts, id LIMIT ?", args + (flow_limit,)))
    return {"a": a, "b": b, **tot, "duration": (tot["last_ts"] - tot["first_ts"]) if tot["flows"] else 0,
            "states": states, "protocols": protocols, "ports": ports,
            "series": [series[k] for k in sorted(series)], "packets_stored": bool(series) or tot["flows"] == 0,
            "alerts": alert_rows, "conversations": flows_rows}
