"""Live capture sessions for the web API.

One capture runs at a time, in a background thread that owns the engine and its
SQLite connection. Everything the thread learns is published as events to any
number of subscribers (the API turns them into a Server-Sent Events stream):

    {"type": "status", "data": {...}}   about once a second, and on every state change
    {"type": "alert",  "data": {...}}   an alert was opened ("new": true) or updated

The results database is a normal run: while the capture is going on, the run
endpoints already read it (flows are written every few seconds).

The "file" source analyses a saved pcap as fast as it can be read (no pacing);
its status snapshot carries "progress" (0..1, the share of the file read).
"""

from __future__ import annotations

import os
import queue
import re
import threading
import time
from datetime import datetime

from .config import load_config

_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")        # Linux interface names (WSL)
_DISTRO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_DURATION = 24 * 3600
SUBSCRIBER_QUEUE = 1000
PCAP_EXTENSIONS = (".pcap", ".pcapng", ".cap")


def labels_near(pcap_path: str) -> str | None:
    """The labels file that belongs to a capture: labels.jsonl next to it, or <stem>-labels.jsonl etc."""
    folder = os.path.dirname(pcap_path)
    stem = os.path.splitext(os.path.basename(pcap_path))[0]
    for name in ("labels.jsonl", f"{stem}-labels.jsonl", f"{stem}.labels.jsonl", f"{stem}.jsonl"):
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate):
            return candidate
    return None


class LiveError(Exception):
    """A request the live manager cannot carry out (the API answers 409)."""


def _text(params: dict, key: str, max_len: int = 200, required: bool = False) -> str | None:
    value = params.get(key)
    if value is None or value == "":
        if required:
            raise ValueError(f"'{key}' is required")
        return None
    if not isinstance(value, str):
        raise ValueError(f"'{key}' must be a string")
    if len(value) > max_len or any(ord(ch) < 32 for ch in value):
        raise ValueError(f"'{key}' is too long or contains control characters")
    return value


def _number(params: dict, key: str, lo: float, hi: float) -> float | None:
    value = params.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"'{key}' must be a number")
    if not lo < value <= hi:
        raise ValueError(f"'{key}' must be > {lo:g} and <= {hi:g}")
    return float(value)


def _db_name(results_dir: str, tag: str) -> str:
    os.makedirs(results_dir, exist_ok=True)
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in tag)[:40]
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(results_dir, f"{safe}-{stamp}.db")
    n = 2
    while os.path.exists(path):
        path = os.path.join(results_dir, f"{safe}-{stamp}-{n}.db")
        n += 1
    return path


class LiveSession:
    def __init__(self, number: int, kind: str, source, db_path: str, cfg: dict, duration: float | None,
                 publish, run_id: str | None = None, meta: dict | None = None):
        self.number = number
        self.meta = meta or {}
        self.run_id = run_id
        self.kind = kind
        self.source = source
        self.description = source.description
        self.db_path = db_path
        self.cfg = cfg
        self.duration = duration
        self.state = "starting"
        self.error: str | None = None
        self.started_at = time.time()
        self.ended_at: float | None = None
        self.snapshot: dict | None = None
        self.stop_event = threading.Event()
        self._publish = publish
        self.thread = threading.Thread(target=self._run, name=f"live-{number}", daemon=True)

    # ------------------------------------------------------------------ thread
    def _run(self) -> None:
        from .engine import Engine, run
        from .storage import Storage

        storage = engine = None
        try:
            storage = Storage(self.db_path, store_packets=self.cfg["capture"]["store_packets"],
                              packet_batch=int(self.cfg["storage"]["packet_batch"]))
            if self.meta:
                storage.set_meta(**self.meta)
            engine = Engine(self.cfg, storage)
            engine.alerts.listeners.append(self._on_alert)
            self._set_state("running", engine)
            run(self.source, engine, duration=self.duration, stop=self.stop_event,
                on_status=self._on_status, status_every=1.0)
        except Exception as exc:          # capture problems arrive as RuntimeError; anything else is a bug
            self.error = str(exc) or exc.__class__.__name__
        finally:
            if storage is not None:
                try:
                    storage.close()
                except Exception as exc:
                    self.error = self.error or f"could not close the results database: {exc}"
            self.ended_at = time.time()
            self._set_state("error" if self.error else "finished", engine)

    def _on_alert(self, alert, is_new: bool) -> None:
        self._publish("alert", {**alert.to_dict(), "new": is_new, "session": self.number, "run_id": self.run_id})

    def _on_status(self, engine) -> None:
        self.snapshot = self._snap(engine)
        self._publish("status", self.status())

    def _set_state(self, state: str, engine) -> None:
        if state == "running" and self.state != "starting":
            state = self.state            # a stop was requested while starting: keep "stopping"
        self.state = state
        if engine is not None:
            self.snapshot = self._snap(engine)
        self._publish("status", self.status())

    def _snap(self, engine) -> dict:
        snap = engine.snapshot()
        snap["alerts"] = len(engine.alerts.all_alerts)
        snap["dropped"] = getattr(self.source, "dropped", 0)
        progress = getattr(self.source, "progress", None)
        if progress is not None or self.kind == "file":
            done = self.state == "finished" and not self.stop_event.is_set()
            snap["progress"] = 1.0 if done else progress
        return snap

    # ------------------------------------------------------------------ view
    def status(self) -> dict:
        end = self.ended_at if self.ended_at is not None else time.time()
        return {"session": self.number, "state": self.state, "kind": self.kind, "source": self.description,
                "db": self.db_path, "run_id": self.run_id, "started_at": self.started_at, "ended_at": self.ended_at,
                "elapsed": round(end - self.started_at, 3), "duration": self.duration, "error": self.error,
                "snapshot": self.snapshot}


class LiveManager:
    def __init__(self, results_dir: str, project_dir: str, config_path: str | None = None,
                 config_overrides: list[str] | None = None, run_id=None):
        self.results_dir = results_dir
        self.run_id = run_id            # callable: database path -> run id (the API's addressing)
        self.project_dir = os.path.realpath(project_dir)
        self.config_path = config_path
        self.config_overrides = list(config_overrides or [])
        self._lock = threading.Lock()
        self._subs_lock = threading.Lock()
        self._subscribers: list[queue.Queue] = []
        self._count = 0
        self.session: LiveSession | None = None

    # ------------------------------------------------------------------ events
    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=SUBSCRIBER_QUEUE)
        with self._subs_lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._subs_lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _publish(self, kind: str, data: dict) -> None:
        with self._subs_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait({"type": kind, "data": data})
            except queue.Full:
                pass        # a client that stopped reading misses events; it can re-read /api/live

    # ------------------------------------------------------------------ control
    def running(self) -> bool:
        s = self.session
        return s is not None and s.thread.is_alive()

    def status(self) -> dict:
        s = self.session
        if s is None:
            return {"session": None, "state": "idle"}
        return s.status()

    def _resolve_pcap(self, path: str) -> str:
        full = os.path.realpath(path if os.path.isabs(path) else os.path.join(self.project_dir, path))
        try:
            inside = os.path.commonpath([full, self.project_dir]) == self.project_dir
        except ValueError:               # another drive on Windows
            inside = False
        if not inside:
            raise ValueError("'path' must be inside the project folder")
        if not full.lower().endswith(PCAP_EXTENSIONS):
            raise ValueError("'path' must be a .pcap, .pcapng or .cap file")
        if not os.path.isfile(full):
            raise ValueError(f"no such file: {path}")
        return full

    def _build_source(self, params: dict):
        from .capture import LiveSource, PcapFileSource, ReplaySource, WslTcpdumpSource

        kind = params.get("source")
        if kind == "file":
            path = self._resolve_pcap(_text(params, "path", max_len=500, required=True))
            name = os.path.splitext(os.path.basename(path))[0]
            if name.lower() in ("capture", "trace", "dump"):          # data/experiments/<run>/capture.pcap
                name = os.path.basename(os.path.dirname(path)) or name
            labels = labels_near(path)
            return kind, PcapFileSource(path), name, ({"labels": labels} if labels else {})
        if kind == "wsl":
            iface = _text(params, "iface", required=True)
            if not _IFACE_RE.match(iface):
                raise ValueError("'iface' is not a valid Linux interface name")
            distro = _text(params, "distro")
            if distro is not None and not _DISTRO_RE.match(distro):
                raise ValueError("'distro' is not a valid WSL distribution name")
            bpf = _text(params, "bpf")
            return kind, WslTcpdumpSource(iface, bpf, distro), f"wsl-{iface}", {}
        if kind == "local":
            iface = _text(params, "iface", required=True)
            return kind, LiveSource(iface, _text(params, "bpf")), f"live-{iface}", {}
        if kind == "replay":
            path = self._resolve_pcap(_text(params, "path", max_len=500, required=True))
            speed = _number(params, "speed", 0, 1000) or 1.0
            loop = params.get("loop", False)
            if not isinstance(loop, bool):
                raise ValueError("'loop' must be true or false")
            name = os.path.splitext(os.path.basename(path))[0]
            return kind, ReplaySource(path, speed, loop), f"replay-{name}", {}
        raise ValueError("'source' must be one of: wsl, local, replay, file")

    def start(self, params: dict) -> dict:
        if not isinstance(params, dict):
            raise ValueError("the request body must be a JSON object")
        allowed = {"source", "iface", "distro", "bpf", "path", "speed", "loop", "duration", "set"}
        unknown = sorted(set(params) - allowed)
        if unknown:
            raise ValueError(f"unknown field(s): {', '.join(unknown)}")
        duration = _number(params, "duration", 0, MAX_DURATION)
        overrides = params.get("set", [])
        if not isinstance(overrides, list) or not all(isinstance(o, str) for o in overrides):
            raise ValueError("'set' must be a list of \"key=value\" strings")
        cfg = load_config(self.config_path, self.config_overrides + overrides)
        kind, source, tag, meta = self._build_source(params)
        if kind == "file" and duration is not None:
            raise ValueError("'duration' does not apply to the file source (it reads the whole file)")
        with self._lock:
            if self.running():
                raise LiveError(f"a capture is already running (session {self.session.number}); stop it first")
            self._count += 1
            db_path = _db_name(self.results_dir, tag)
            session = LiveSession(self._count, kind, source, db_path, cfg, duration, self._publish,
                                  self.run_id(db_path) if self.run_id else None, meta)
            self.session = session
            session.thread.start()
        return session.status()

    def stop(self, timeout: float = 15.0) -> dict:
        with self._lock:
            s = self.session
            if s is None or not s.thread.is_alive():
                raise LiveError("no capture is running")
            if s.state == "running" or s.state == "starting":
                s.state = "stopping"
            s.stop_event.set()
            close = getattr(s.source, "close", None)
            if close is not None:
                close()           # unblocks sources that are waiting for packets
        s.thread.join(timeout)
        return s.status()

    def shutdown(self, timeout: float = 15.0) -> None:
        if self.running():
            try:
                self.stop(timeout)
            except LiveError:
                pass
        with self._subs_lock:
            subs, self._subscribers = self._subscribers, []
        for q in subs:
            try:
                q.put_nowait(None)          # tells open event streams to end
            except queue.Full:
                pass
