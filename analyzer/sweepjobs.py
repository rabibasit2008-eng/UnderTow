"""Threshold sweeps for the web API: one job at a time, in a background thread.

A job parses a capture once, replays it under every combination of the chosen
settings and scores each against the capture's labels (see sweep.py). Finished
sweeps are saved as JSON under results/sweeps/ so they survive a restart.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from datetime import datetime

from .config import apply_overrides

MAX_PARAMS = 2
MAX_VALUES = 12
MAX_COMBOS = 60
SWEEPABLE = ("rules.", "statistical.")
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


class SweepError(Exception):
    """A request the sweep runner cannot carry out now (the API answers 409)."""


def _lookup(cfg: dict, path: str):
    node = cfg
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            raise ValueError(f"unknown setting: {path}")
        node = node[key]
    return node


def _nested(path: str, value) -> dict:
    out: dict = {}
    cur = out
    keys = path.split(".")
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value
    return out


def validate_grid(base_cfg: dict, grid) -> dict[str, list]:
    """Check a {"setting.path": [values]} grid: numeric detector settings only, sane sizes."""
    if not isinstance(grid, dict) or not grid:
        raise ValueError("'grid' must be an object like {\"rules.connection_burst.max_attempts\": [20, 40]}")
    if len(grid) > MAX_PARAMS:
        raise ValueError(f"sweep at most {MAX_PARAMS} settings at once")
    out = {}
    for path, values in grid.items():
        if not isinstance(path, str) or not path.startswith(SWEEPABLE):
            raise ValueError(f"only detector settings (rules.* or statistical.*) can be swept, not {path!r}")
        current = _lookup(base_cfg, path)
        if isinstance(current, bool) or not isinstance(current, (int, float)):
            raise ValueError(f"{path} is not a number and cannot be swept")
        if not isinstance(values, list) or not values:
            raise ValueError(f"values for {path} must be a non-empty list")
        if len(values) > MAX_VALUES:
            raise ValueError(f"at most {MAX_VALUES} values per setting")
        clean = []
        for v in values:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                raise ValueError(f"values for {path} must be non-negative numbers")
            apply_overrides(base_cfg, _nested(path, v))        # raises on a type mismatch
            if v not in clean:
                clean.append(v)
        out[path] = sorted(clean)
    total = math.prod(len(v) for v in out.values())
    if total > MAX_COMBOS:
        raise ValueError(f"{total} combinations is too many (at most {MAX_COMBOS})")
    return out


class SweepJob:
    def __init__(self, number: int, pcap: str, labels: str, family: str, grid: dict, cfg: dict,
                 out_dir: str, rel):
        self.number = number
        self.pcap, self.labels, self.family, self.grid, self.cfg = pcap, labels, family, grid, cfg
        self.out_dir, self.rel = out_dir, rel
        self.total = math.prod(len(v) for v in grid.values())
        self.done = 0
        self.records = None
        self.state = "parsing"
        self.error: str | None = None
        self.saved_id: str | None = None
        self.started_at = time.time()
        self.ended_at: float | None = None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name=f"sweep-{number}", daemon=True)

    def _run(self) -> None:
        from .evaluation import load_labels
        from .sweep import load_records, run_sweep

        try:
            labels = load_labels(self.labels)
            records = load_records(self.pcap, self.cfg)
            self.records = len(records)
            if not records:
                raise RuntimeError("the capture has no packets that could be read")
            self.state = "running"
            rows = run_sweep(records, labels, self.cfg, self.grid, self.family,
                             progress=self._progress, stop=self.stop_event)
            if self.stop_event.is_set():
                self.state = "cancelled"
                return
            self.saved_id = self._save(rows, len(labels))
            self.state = "finished"
        except Exception as exc:
            self.error = str(exc) or exc.__class__.__name__
            self.state = "error"
        finally:
            self.ended_at = time.time()

    def _progress(self, done: int, _total: int) -> None:
        self.done = done

    def _save(self, rows: list[dict], n_labels: int) -> str:
        os.makedirs(self.out_dir, exist_ok=True)
        stem = os.path.splitext(os.path.basename(self.pcap))[0]
        if stem.lower() in ("capture", "trace", "dump"):
            stem = os.path.basename(os.path.dirname(self.pcap)) or stem
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in stem)[:40]
        base = f"{safe}-{datetime.now():%Y%m%d-%H%M%S}"
        sweep_id, n = base, 2
        while os.path.exists(os.path.join(self.out_dir, f"{sweep_id}.json")):
            sweep_id, n = f"{base}-{n}", n + 1
        doc = {"id": sweep_id, "created": time.time(), "took": round(time.time() - self.started_at, 2),
               "pcap": self.rel(self.pcap), "labels": self.rel(self.labels), "label_count": n_labels,
               "packets": self.records, "family": self.family, "grid": self.grid,
               "baseline": {p: _lookup(self.cfg, p) for p in self.grid}, "rows": rows}
        tmp = os.path.join(self.out_dir, f".{sweep_id}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, default=str, allow_nan=False)
        os.replace(tmp, os.path.join(self.out_dir, f"{sweep_id}.json"))
        return sweep_id

    def status(self) -> dict:
        end = self.ended_at if self.ended_at is not None else time.time()
        return {"job": self.number, "state": self.state, "pcap": self.rel(self.pcap), "family": self.family,
                "grid": self.grid, "done": self.done, "total": self.total, "packets": self.records,
                "elapsed": round(end - self.started_at, 2), "error": self.error, "sweep_id": self.saved_id}


class SweepRunner:
    def __init__(self, out_dir: str):
        self.out_dir = out_dir
        self._lock = threading.Lock()
        self._count = 0
        self.job: SweepJob | None = None

    def running(self) -> bool:
        return self.job is not None and self.job.thread.is_alive()

    def status(self) -> dict | None:
        return self.job.status() if self.job else None

    def start(self, pcap: str, labels: str, family: str, grid: dict, cfg: dict, rel) -> dict:
        if family not in ("rule", "stat"):
            raise ValueError("'family' must be rule or stat")
        grid = validate_grid(cfg, grid)
        with self._lock:
            if self.running():
                raise SweepError("a sweep is already running; wait for it or cancel it")
            self._count += 1
            self.job = SweepJob(self._count, pcap, labels, family, grid, cfg, self.out_dir, rel)
            self.job.thread.start()
            return self.job.status()

    def cancel(self) -> dict:
        with self._lock:
            if not self.running():
                raise SweepError("no sweep is running")
            self.job.stop_event.set()
        self.job.thread.join(30)
        return self.job.status()

    def shutdown(self) -> None:
        if self.running():
            self.job.stop_event.set()
            self.job.thread.join(10)

    # ------------------------------------------------------------------ saved sweeps
    def list(self) -> list[dict]:
        if not os.path.isdir(self.out_dir):
            return []
        out = []
        for name in os.listdir(self.out_dir):
            if not name.endswith(".json") or name.startswith("."):
                continue
            try:
                doc = self.load(name[:-5])
            except (OSError, ValueError):
                continue
            rows = doc.get("rows") or []
            best = max(rows, key=lambda r: ((r.get("detection_rate") or 0), -(r.get("false_alarms") or 0),
                                             -(r.get("mean_delay") or 0)),
                       default=None)
            out.append({k: doc.get(k) for k in ("id", "created", "took", "pcap", "labels", "family", "grid",
                                                 "baseline", "packets")}
                       | {"combinations": len(rows), "best": best})
        out.sort(key=lambda d: d.get("created") or 0, reverse=True)
        return out

    def load(self, sweep_id: str) -> dict:
        if not _ID_RE.match(sweep_id) or sweep_id.startswith("."):
            raise FileNotFoundError(sweep_id)
        with open(os.path.join(self.out_dir, f"{sweep_id}.json"), encoding="utf-8") as fh:
            return json.load(fh)
