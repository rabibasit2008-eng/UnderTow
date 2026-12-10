"""Threshold sweep: replay one capture under many configurations and evaluate each.

The pcap is parsed once into PacketRecords; each configuration is replayed in
memory (no database), so a sweep over dozens of settings is quick.
"""

from __future__ import annotations

import itertools

from .config import apply_overrides, parse_override
from .engine import Engine
from .evaluation import Label, evaluate
from .packet import PacketRecord, ensure_scapy_layers, parse_packet


def load_records(pcap_path: str, cfg: dict) -> list[PacketRecord]:
    from scapy.utils import PcapReader

    ensure_scapy_layers()
    snap = int(cfg["capture"]["evidence_snaplen"])
    psnap = int(cfg["capture"]["payload_snaplen"])
    records = []
    with PcapReader(pcap_path) as reader:
        for i, pkt in enumerate(reader, start=1):
            try:
                records.append(parse_packet(pkt, i, snap, psnap))
            except Exception:
                continue
    return records


def replay(records: list[PacketRecord], cfg: dict) -> Engine:
    engine = Engine(cfg, storage=None)
    for rec in records:
        rec.flow_id = None
        engine.process_record(rec)
    engine.finish()
    return engine


def alerts_of(engine: Engine) -> list[dict]:
    return [a.to_dict() for a in engine.alerts.all_alerts]


def parse_grid(params: list[str]) -> dict[str, list]:
    """['rules.x.y=1,2,3', ...] -> {'rules.x.y': [1, 2, 3]}"""
    grid = {}
    for p in params:
        if "=" not in p:
            raise ValueError(f"--param must look like key.path=v1,v2,..., got {p!r}")
        path, values = p.split("=", 1)
        parsed = []
        for v in values.split(","):
            leaf = parse_override(f"{path}={v}")
            node = leaf
            while isinstance(node, dict):
                (node,) = node.values()
            parsed.append(node)
        grid[path.strip()] = parsed
    return grid


def _nested(path: str, value) -> dict:
    out: dict = {}
    cur = out
    keys = path.split(".")
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value
    return out


def run_sweep(records: list[PacketRecord], labels: list[Label], base_cfg: dict, grid: dict[str, list],
              family: str = "rule", progress=None, stop=None) -> list[dict]:
    """One row per combination of values. `progress(done, total)` is called after each one;
    `stop` (a threading.Event) ends the sweep early."""
    rows = []
    paths = list(grid)
    combos = list(itertools.product(*(grid[p] for p in paths)))
    for combo in combos:
        if stop is not None and stop.is_set():
            break
        cfg = base_cfg
        for path, value in zip(paths, combo):
            cfg = apply_overrides(cfg, _nested(path, value))
        engine = replay(records, cfg)
        res = evaluate(alerts_of(engine), labels, cfg["evaluation"], family, engine.first_ts, engine.last_ts)
        rows.append({**dict(zip(paths, combo)), "detection_rate": res["detection_rate"],
                     "mean_delay": res["delay"]["mean"], "alerts": res["alerts"],
                     "false_alarms": res["false_alarms"], "precision": res["precision"],
                     "window_fpr": res["window_fpr"]})
        if progress is not None:
            progress(len(rows), len(combos))
    return rows
