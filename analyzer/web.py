"""HTTP/JSON API for the dashboard (Flask).

    python -m analyzer serve                 # http://127.0.0.1:5000

A *run* is one results database (an analyzed pcap or a live capture). Runs are
found under results/ and data/ and addressed by a short id. Every response is
JSON except the evidence pcap download and the event stream.

  GET  /api                                  endpoint list
  GET  /api/health
  GET  /api/config                           effective default settings (thresholds etc.)
  POST /api/config/check                     {"set": ["key=value", ...]} -> 200 if valid, else 400 + reason
  GET  /api/runs                             all runs, newest first
  GET  /api/runs/<run>                       one run: file info and capture metadata
  GET  /api/runs/<run>/overview              totals, protocols, top talkers, flow states, alerts per rule
  GET  /api/runs/<run>/timeseries            per-second packets/bytes/new flows   ?since=&limit=
  GET  /api/runs/<run>/flows                 ?host=&app=&state=&since=&order=&limit=&offset=
  GET  /api/runs/<run>/flows/<id>            one flow and its packets             ?packets=
  GET  /api/runs/<run>/peers                 hosts that talked with one host, busiest first   ?host=&limit=
  GET  /api/runs/<run>/pair                  traffic between two hosts, each direction   ?a=&b=&flows=
  GET  /api/runs/<run>/alerts                ?rule=&family=&since=&limit=
  GET  /api/runs/<run>/alerts/<id>           explanation and evidence packets
  GET  /api/runs/<run>/alerts/<id>/pcap      evidence as a pcap file (Wireshark)
  GET  /api/runs/<run>/evaluation            detection rate / FPR / delay vs. labels   ?family=&labels=
                                             (labels= a labels file inside the project; default: found
                                             next to the database, or the one given to `analyze --labels`)
  GET  /api/live                             live capture status and latest snapshot
  POST /api/live/start                       {"source": "wsl"|"local"|"replay"|"file", ...}  ("file" = analyse
                                             a saved pcap as fast as possible; "set" = setting overrides)
  POST /api/live/stop
  GET  /api/live/events                      Server-Sent Events: status (1/s) and alerts
  GET  /api/interfaces                       local capture interfaces (Npcap)
  GET  /api/captures                         saved pcap files under the run folders, with their labels file
  GET  /api/sweeps                           the current sweep job (if any) and all saved sweeps
  POST /api/sweeps                           {"path": pcap, "family": "rule"|"stat", "grid": {setting: [values]},
                                             "labels"?: file, "set"?: ["key=value", ...]}  -> starts a sweep
  POST /api/sweeps/cancel                    cancel the running sweep
  GET  /api/sweeps/<id>                      one saved sweep: every combination and its scores

If a UI folder with an index.html exists (ui/dist or ui), it is served at /.
"""

from __future__ import annotations

import hashlib
import json
import math
import mimetypes
import os
import queue
import sqlite3
import tempfile
import time

from flask import Flask, Response, g, jsonify, request, send_from_directory
from flask.json.provider import DefaultJSONProvider
from werkzeug.exceptions import HTTPException, NotFound

from . import __version__, queries
from .config import load_config
from .live import LiveError, LiveManager, labels_near
from .sweepjobs import SweepError, SweepRunner

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Windows can map these to text/plain in the registry; browsers refuse modules served that way.
for _ext, _type in ((".js", "text/javascript"), (".mjs", "text/javascript"), (".css", "text/css"),
                    (".svg", "image/svg+xml"), (".json", "application/json")):
    mimetypes.add_type(_type, _ext)
EVENT_KEEPALIVE = 15.0
LIMITS = {"flows": 5000, "alerts": 5000, "timeseries": 86400, "packets": 5000, "top": 100}


# ---------------------------------------------------------------------------- JSON
def _clean(value):
    """Make a value strict-JSON safe: NaN/Infinity become null, sets/tuples become lists."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_clean(v) for v in value]
    return value


class _JSON(DefaultJSONProvider):
    sort_keys = False

    def dumps(self, obj, **kwargs):
        kwargs.setdefault("default", str)
        kwargs.setdefault("allow_nan", False)
        return json.dumps(_clean(obj), **kwargs)


def _sse(kind: str, data) -> str:
    return f"event: {kind}\ndata: {json.dumps(_clean(data), default=str, allow_nan=False)}\n\n"


# ---------------------------------------------------------------------------- runs
def within(path: str, folder: str) -> bool:
    """True if `path` is `folder` or inside it (False for another drive on Windows)."""
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(folder)]) == os.path.realpath(folder)
    except ValueError:
        return False


class RunIndex:
    """Finds results databases and the labels file that belongs to each."""

    def __init__(self, project_dir: str, roots: list[str]):
        self.project_dir = os.path.realpath(project_dir)
        self.roots = [os.path.realpath(r) for r in roots]

    def run_id(self, path: str) -> str:
        return hashlib.sha1(self.rel(path).encode("utf-8")).hexdigest()[:12]

    def rel(self, path: str) -> str:
        try:
            return os.path.relpath(path, self.project_dir).replace(os.sep, "/")
        except ValueError:                 # another drive on Windows
            return path.replace(os.sep, "/")

    def paths(self) -> list[str]:
        found = []
        for root in self.roots:
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                found += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith(".db")]
        return found

    def find(self, run_id: str) -> str | None:
        for p in self.paths():
            if self.run_id(p) == run_id:
                return p
        return None

    def labels_for(self, path: str, meta: dict | None = None) -> str | None:
        m = (meta or {}).get("labels")
        if isinstance(m, str) and os.path.isfile(m):
            return m
        folder = os.path.dirname(path)
        stem = os.path.splitext(os.path.basename(path))[0]
        for name in ("labels.jsonl", f"{stem}-labels.jsonl", f"{stem}.labels.jsonl", "labels.json"):
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate):
                return candidate
        below = [os.path.join(folder, d, "labels.jsonl") for d in sorted(os.listdir(folder))
                 if os.path.isfile(os.path.join(folder, d, "labels.jsonl"))]
        return below[0] if len(below) == 1 else None

    def info(self, path: str, active_db: str | None = None) -> dict:
        st = os.stat(path)
        root = next((r for r in self.roots if within(path, r)), self.project_dir)
        name = os.path.relpath(path, root).replace(os.sep, "/")
        out = {"id": self.run_id(path), "name": name[:-3] if name.lower().endswith(".db") else name,
               "path": self.rel(path), "size": st.st_size, "modified": st.st_mtime,
               "active": bool(active_db) and os.path.realpath(active_db) == os.path.realpath(path)}
        meta = {}
        try:
            conn = queries.connect(path)
            try:
                meta = queries.meta(conn)
                out["alerts"] = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            out["error"] = f"not a readable results database ({exc})"
        out.update({"source": meta.get("source"), "live": bool(meta.get("live")),
                    "started_at": meta.get("started_at"), "closed_at": meta.get("closed_at"),
                    "packets": meta.get("packets"), "flows": meta.get("flows"),
                    "first_ts": meta.get("first_ts"), "last_ts": meta.get("last_ts")})
        labels = self.labels_for(path, meta)
        out["labels"] = self.rel(labels) if labels else None
        return out


# ---------------------------------------------------------------------------- app
def create_app(project_dir: str = PROJECT_DIR, run_roots: list[str] | None = None,
               results_dir: str | None = None, ui_dir: str | None = None, cors: bool = False,
               config_path: str | None = None, config_overrides: list[str] | None = None) -> Flask:
    project_dir = os.path.realpath(project_dir)
    results_dir = results_dir or os.path.join(project_dir, "results")
    roots = run_roots or [results_dir, os.path.join(project_dir, "data")]
    if ui_dir is None:
        for candidate in (os.path.join(project_dir, "ui", "dist"), os.path.join(project_dir, "ui")):
            if os.path.isfile(os.path.join(candidate, "index.html")):
                ui_dir = candidate
                break

    base_cfg = load_config(config_path, config_overrides)      # fail at start-up on a bad config
    app = Flask(__name__, static_folder=None)
    app.json = _JSON(app)
    index = RunIndex(project_dir, roots)
    live = LiveManager(results_dir, project_dir, config_path, config_overrides, run_id=index.run_id)
    sweeps = SweepRunner(os.path.join(results_dir, "sweeps"))
    app.extensions["analyzer"] = {"index": index, "live": live, "sweeps": sweeps, "config": base_cfg}

    # ------------------------------------------------------------------ helpers
    def fail(status: int, message: str):
        resp = jsonify({"error": message})
        resp.status_code = status
        return resp

    def arg_int(name: str, default: int | None, lo: int, hi: int) -> int | None:
        raw = request.args.get(name)
        if raw is None or raw == "":
            return default
        try:
            value = int(raw)
        except ValueError:
            raise _BadRequest(f"'{name}' must be an integer") from None
        if not lo <= value <= hi:
            raise _BadRequest(f"'{name}' must be between {lo} and {hi}")
        return value

    def arg_float(name: str) -> float | None:
        raw = request.args.get(name)
        if raw is None or raw == "":
            return None
        try:
            value = float(raw)
        except ValueError:
            raise _BadRequest(f"'{name}' must be a number") from None
        if not math.isfinite(value):
            raise _BadRequest(f"'{name}' must be a finite number")
        return value

    def arg_str(name: str, choices: tuple[str, ...] | None = None) -> str | None:
        raw = request.args.get(name)
        if raw is None or raw == "":
            return None
        if choices is not None and raw not in choices:
            raise _BadRequest(f"'{name}' must be one of: {', '.join(choices)}")
        return raw

    def open_run(run_id: str):
        path = index.find(run_id)
        if path is None:
            raise NotFound(f"no run with id {run_id!r}")
        conn = queries.connect(path)
        try:
            conn.execute("SELECT 1 FROM meta LIMIT 1")
        except sqlite3.Error as exc:
            conn.close()
            raise _Conflict(f"run {run_id} is not a readable results database ({exc})") from None
        g.conns = getattr(g, "conns", []) + [conn]
        return path, conn

    def active_db() -> str | None:
        return live.session.db_path if live.running() else None

    @app.teardown_appcontext
    def _close(_exc):
        for conn in getattr(g, "conns", []):
            conn.close()

    @app.errorhandler(_BadRequest)
    def _bad(exc):
        return fail(400, str(exc))

    @app.errorhandler(_Conflict)
    def _conflict(exc):
        return fail(409, str(exc))

    @app.errorhandler(HTTPException)
    def _http(exc):
        if not request.path.startswith("/api"):
            return exc
        return fail(exc.code or 500, exc.description or exc.name)

    @app.errorhandler(Exception)
    def _unexpected(exc):
        app.logger.exception("unhandled error")
        return fail(500, f"internal error: {exc.__class__.__name__}: {exc}")

    if cors:
        @app.after_request
        def _cors(resp):
            if request.path.startswith("/api"):
                resp.headers["Access-Control-Allow-Origin"] = "*"
                resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            return resp

    # ------------------------------------------------------------------ general
    @app.get("/api")
    def api_index():
        return {"name": "network traffic analyzer", "version": __version__,
                "endpoints": [ln.strip() for ln in __doc__.splitlines() if ln.strip().startswith(("GET", "POST"))]}

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "time": time.time(), "live": live.status()["state"]}

    @app.get("/api/config")
    def config():
        return base_cfg

    @app.post("/api/config/check")
    def config_check():
        params = request.get_json(silent=True)
        overrides = params.get("set") if isinstance(params, dict) else None
        if not isinstance(overrides, list) or not all(isinstance(o, str) for o in overrides):
            return fail(400, "send {\"set\": [\"key=value\", ...]}")
        try:
            load_config(config_path, list(config_overrides or []) + overrides)
        except ValueError as exc:
            return fail(400, str(exc))
        return {"ok": True}

    @app.get("/api/interfaces")
    def interfaces():
        from .capture import list_interfaces
        try:
            return {"interfaces": list_interfaces()}
        except Exception as exc:
            return fail(503, f"cannot list local interfaces ({exc}); on Windows this needs Npcap")

    @app.get("/api/captures")
    def captures():
        from .live import PCAP_EXTENSIONS
        found = []
        for root in index.roots:
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                for f in sorted(filenames):
                    if f.lower().endswith(PCAP_EXTENSIONS):
                        full = os.path.join(dirpath, f)
                        st = os.stat(full)
                        labels = labels_near(full)
                        found.append({"path": index.rel(full), "size": st.st_size, "modified": st.st_mtime,
                                      "labels": index.rel(labels) if labels else None})
        found.sort(key=lambda c: c["modified"], reverse=True)
        return {"captures": found}

    # ------------------------------------------------------------------ runs
    @app.get("/api/runs")
    def runs():
        active = active_db()
        items = [index.info(p, active) for p in index.paths()]
        items.sort(key=lambda r: (r.get("started_at") or r["modified"]), reverse=True)
        return {"runs": items}

    @app.get("/api/runs/<run_id>")
    def run_info(run_id):
        path, conn = open_run(run_id)
        out = index.info(path, active_db())
        out["meta"] = queries.meta(conn)
        return out

    @app.get("/api/runs/<run_id>/overview")
    def overview(run_id):
        _, conn = open_run(run_id)
        return queries.overview(conn, top_n=arg_int("top", 10, 1, LIMITS["top"]))

    @app.get("/api/runs/<run_id>/timeseries")
    def timeseries(run_id):
        _, conn = open_run(run_id)
        since = arg_int("since", None, 0, 2**42)
        limit = arg_int("limit", 3600, 1, LIMITS["timeseries"])
        return {"series": queries.timeseries(conn, since=since, limit=limit)}

    @app.get("/api/runs/<run_id>/flows")
    def flows(run_id):
        _, conn = open_run(run_id)
        filters = {"host": arg_str("host"), "app": arg_str("app"), "state": arg_str("state"),
                   "since": arg_float("since")}
        order = arg_str("order", tuple(queries.FLOW_ORDERS)) or "last_ts"
        limit = arg_int("limit", 200, 1, LIMITS["flows"])
        offset = arg_int("offset", 0, 0, 2**31)
        return {"total": queries.count_flows(conn, **filters), "offset": offset, "limit": limit,
                "flows": queries.flows(conn, order=order, limit=limit, offset=offset, **filters)}

    @app.get("/api/runs/<run_id>/flows/<int:flow_id>")
    def flow(run_id, flow_id):
        _, conn = open_run(run_id)
        row = queries.flow(conn, flow_id)
        if row is None:
            raise NotFound(f"no flow #{flow_id} in run {run_id}")
        row["packets"] = queries.flow_packets(conn, flow_id, limit=arg_int("packets", 500, 1, LIMITS["packets"]))
        return row

    def arg_host(name: str) -> str:
        raw = (request.args.get(name) or "").strip()
        if not raw:
            raise _BadRequest(f"'{name}' is required: an IP address from this run")
        if len(raw) > 64 or any(c.isspace() for c in raw):
            raise _BadRequest(f"'{name}' is not a valid host")
        return raw

    @app.get("/api/runs/<run_id>/peers")
    def peers(run_id):
        _, conn = open_run(run_id)
        host = arg_host("host")
        return {"host": host, "peers": queries.peers(conn, host, limit=arg_int("limit", 50, 1, 500))}

    @app.get("/api/runs/<run_id>/pair")
    def pair(run_id):
        _, conn = open_run(run_id)
        a, b = arg_host("a"), arg_host("b")
        if a == b:
            raise _BadRequest("'a' and 'b' must be two different hosts")
        return queries.pair(conn, a, b, flow_limit=arg_int("flows", 500, 1, LIMITS["flows"]))

    @app.get("/api/runs/<run_id>/alerts")
    def alerts(run_id):
        _, conn = open_run(run_id)
        rows = queries.alerts(conn, rule=arg_str("rule"), family=arg_str("family", ("rule", "stat")),
                              since=arg_float("since"), limit=arg_int("limit", 500, 1, LIMITS["alerts"]))
        return {"alerts": rows}

    @app.get("/api/runs/<run_id>/alerts/<int:alert_id>")
    def alert(run_id, alert_id):
        _, conn = open_run(run_id)
        row = queries.alert_detail(conn, alert_id)
        if row is None:
            raise NotFound(f"no alert #{alert_id} in run {run_id}")
        return row

    @app.get("/api/runs/<run_id>/alerts/<int:alert_id>/pcap")
    def alert_pcap(run_id, alert_id):
        _, conn = open_run(run_id)
        if queries.alert_detail(conn, alert_id) is None:
            raise NotFound(f"no alert #{alert_id} in run {run_id}")
        fd, tmp = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            n = queries.export_evidence_pcap(conn, alert_id, tmp)
            if n == 0:
                raise NotFound(f"alert #{alert_id} has no evidence packets")
            with open(tmp, "rb") as fh:
                data = fh.read()
        finally:
            os.remove(tmp)
        return Response(data, mimetype="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f'attachment; filename="run-{run_id}-alert-{alert_id}.pcap"',
            "X-Packet-Count": str(n)})

    @app.get("/api/runs/<run_id>/evaluation")
    def evaluation(run_id):
        from .evaluation import evaluate, load_labels

        path, conn = open_run(run_id)
        family = arg_str("family", ("rule", "stat", "all")) or "all"
        meta = queries.meta(conn)
        chosen = arg_str("labels")
        if chosen is not None:
            labels_path = os.path.realpath(os.path.join(project_dir, chosen))
            if not within(labels_path, project_dir) or not labels_path.lower().endswith((".jsonl", ".json")):
                raise _BadRequest("'labels' must be a .jsonl or .json file inside the project folder")
            if not os.path.isfile(labels_path):
                raise NotFound(f"no such labels file: {chosen}")
        else:
            labels_path = index.labels_for(path, meta)
        if labels_path is None:
            raise NotFound("no labels file found for this run (expected labels.jsonl next to the database); "
                           "pass ?labels=<path inside the project>")
        try:
            labels = load_labels(labels_path)
        except (OSError, ValueError, KeyError) as exc:
            raise _Conflict(f"cannot read labels {index.rel(labels_path)}: {exc}") from None
        run_cfg = meta.get("config")
        eval_cfg = run_cfg["evaluation"] if isinstance(run_cfg, dict) and "evaluation" in run_cfg \
            else base_cfg["evaluation"]
        start, end = queries.capture_range(conn)
        rows = queries.alerts(conn, limit=10_000_000)
        families = ["rule", "stat"] if family == "all" else [family]
        return {"labels_path": index.rel(labels_path),
                "labels": [{"id": lb.id, "type": lb.type, "attacker": lb.attacker, "target": lb.target,
                            "start": lb.start, "end": lb.end} for lb in labels],
                "results": [evaluate(rows, labels, eval_cfg, fam, start, end) for fam in families]}

    # ------------------------------------------------------------------ sweeps
    def project_labels(chosen: str) -> str:
        labels_path = os.path.realpath(os.path.join(project_dir, chosen))
        if not within(labels_path, project_dir) or not labels_path.lower().endswith((".jsonl", ".json")):
            raise _BadRequest("'labels' must be a .jsonl or .json file inside the project folder")
        if not os.path.isfile(labels_path):
            raise NotFound(f"no such labels file: {chosen}")
        return labels_path

    @app.get("/api/sweeps")
    def sweep_list():
        return {"job": sweeps.status(), "sweeps": sweeps.list()}

    @app.post("/api/sweeps")
    def sweep_start():
        params = request.get_json(silent=True)
        if not isinstance(params, dict):
            return fail(400, "send a JSON object with path, family and grid")
        unknown = sorted(set(params) - {"path", "labels", "family", "grid", "set"})
        if unknown:
            return fail(400, f"unknown field(s): {', '.join(unknown)}")
        path = params.get("path")
        if not isinstance(path, str) or not path:
            return fail(400, "'path' (a capture file inside the project) is required")
        overrides = params.get("set", [])
        if not isinstance(overrides, list) or not all(isinstance(o, str) for o in overrides):
            return fail(400, "'set' must be a list of \"key=value\" strings")
        try:
            pcap = live._resolve_pcap(path)
            chosen = params.get("labels")
            if chosen is not None and not isinstance(chosen, str):
                raise ValueError("'labels' must be a string")
            labels = project_labels(chosen) if chosen else labels_near(pcap)
            if labels is None:
                raise ValueError("this capture has no labels file next to it (labels.jsonl), "
                                 "so there is nothing to score against; pass 'labels'")
            cfg = load_config(config_path, list(config_overrides or []) + overrides)
            out = sweeps.start(pcap, labels, params.get("family", "rule"), params.get("grid"), cfg, index.rel)
        except ValueError as exc:
            return fail(400, str(exc))
        except SweepError as exc:
            return fail(409, str(exc))
        return out, 201

    @app.post("/api/sweeps/cancel")
    def sweep_cancel():
        try:
            return sweeps.cancel()
        except SweepError as exc:
            return fail(409, str(exc))

    @app.get("/api/sweeps/<sweep_id>")
    def sweep_get(sweep_id):
        try:
            return sweeps.load(sweep_id)
        except FileNotFoundError:
            raise NotFound(f"no sweep {sweep_id!r}") from None
        except (OSError, ValueError) as exc:
            raise _Conflict(f"sweep {sweep_id} cannot be read ({exc})") from None

    # ------------------------------------------------------------------ live
    @app.get("/api/live")
    def live_status():
        out = live.status()
        if out.get("db"):
            out["run_id"] = index.run_id(out["db"])
        return out

    @app.post("/api/live/start")
    def live_start():
        params = request.get_json(silent=True)
        if params is None:
            return fail(400, "send a JSON object, e.g. {\"source\": \"wsl\", \"iface\": \"labbr\"}")
        try:
            out = live.start(params)
        except ValueError as exc:
            return fail(400, str(exc))
        except LiveError as exc:
            return fail(409, str(exc))
        out["run_id"] = index.run_id(out["db"])
        return out, 201

    @app.post("/api/live/stop")
    def live_stop():
        try:
            out = live.stop()
        except LiveError as exc:
            return fail(409, str(exc))
        out["run_id"] = index.run_id(out["db"])
        return out

    @app.get("/api/live/events")
    def live_events():
        q = live.subscribe()

        def stream():
            try:
                yield "retry: 3000\n\n"
                yield _sse("status", live.status())
                while True:
                    try:
                        event = q.get(timeout=EVENT_KEEPALIVE)
                    except queue.Empty:
                        yield ": keepalive\n\n"
                        continue
                    if event is None:            # server shutting down
                        return
                    yield _sse(event["type"], event["data"])
            finally:
                live.unsubscribe(q)

        return Response(stream(), mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------------ UI
    if ui_dir:
        @app.get("/")
        @app.get("/<path:asset>")
        def ui(asset: str = "index.html"):
            if asset.startswith("api/") or asset == "api":
                raise NotFound()
            full = os.path.join(ui_dir, asset)
            if os.path.isfile(full):
                return send_from_directory(ui_dir, asset)
            return send_from_directory(ui_dir, "index.html")      # client-side routes
    else:
        @app.get("/")
        def root():
            return {"message": "API is running. No UI found (ui/index.html); see /api for the endpoints."}

    return app


class _BadRequest(Exception):
    pass


class _Conflict(Exception):
    pass
