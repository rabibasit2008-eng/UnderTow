"""Command-line interface.  Run `python -m analyzer -h` for the list of commands."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from contextlib import closing
from datetime import datetime

from . import __version__
from .config import load_config

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(PROJECT_DIR, "results")


def _clock(ts: float | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _cfg(args) -> dict:
    return load_config(args.config, args.set)


def _default_db(tag: str) -> str:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in tag)[:40]
    return os.path.join(RESULTS_DIR, f"{safe}-{datetime.now():%Y%m%d-%H%M%S}.db")


def _open_storage(args, cfg, tag: str):
    from .storage import Storage

    path = args.db or _default_db(tag)
    existed = os.path.exists(path)
    storage = Storage(path, store_packets=cfg["capture"]["store_packets"],
                      packet_batch=int(cfg["storage"]["packet_batch"]))
    if existed and not storage.is_empty() and not args.append:
        storage.conn.close()
        sys.exit(f"error: {path} already has results. Use a new --db path or pass --append.")
    return storage


def _print_alert(alert, is_new: bool) -> None:
    if is_new:
        print(f"[{_clock(alert.first_ts)}] ALERT #{alert.id} {alert.rule} ({alert.severity}): {alert.summary}",
              flush=True)


def _status(engine) -> None:
    snap = engine.rates.snapshot(window=5)
    print(f"  ... {engine.packets} packets, {len(engine.flows)} active flows, "
          f"{snap['avg_pps']:.0f} pkt/s, {len(engine.alerts.all_alerts)} alerts", flush=True)


def _run_capture(args, source, tag: str, **extra_meta) -> str:
    from .engine import Engine, run

    cfg = _cfg(args)
    storage = _open_storage(args, cfg, tag)
    if extra_meta:
        storage.set_meta(**extra_meta)
    engine = Engine(cfg, storage)
    if not args.quiet:
        engine.alerts.listeners.append(_print_alert)
    print(f"Source : {source.description}\nResults: {storage.path}", flush=True)
    started = time.time()
    error = None
    try:
        run(source, engine, duration=getattr(args, "duration", None),
            on_status=None if args.quiet or not source.live else _status)
    except RuntimeError as exc:
        error = str(exc)
    finally:
        storage.close()
    took = time.time() - started
    print(f"Done: {engine.packets} packets, {engine.flows.total_flows} flows, "
          f"{len(engine.alerts.all_alerts)} alerts, {engine.non_ip} non-IP, {engine.parse_errors} unparsable, "
          f"{took:.1f} s")
    if engine.packets and engine.non_ip == engine.packets:
        print("warning: no IP packets were decoded - check the capture's link type / interface")
    if getattr(source, "dropped", 0):
        print(f"warning: {source.dropped} packets dropped because the analyzer fell behind")
    if error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
    return storage.path


# ---------------------------------------------------------------------------- commands
def cmd_analyze(args) -> None:
    from .capture import PcapFileSource

    if not os.path.isfile(args.pcap):
        sys.exit(f"error: no such file {args.pcap}")
    if args.labels and not os.path.isfile(args.labels):
        sys.exit(f"error: no such file {args.labels}")
    extra = {"labels": os.path.abspath(args.labels)} if args.labels else {}
    path = _run_capture(args, PcapFileSource(args.pcap), os.path.splitext(os.path.basename(args.pcap))[0],
                        **extra)
    if args.labels:
        args.db = path
        cmd_evaluate(args)


def cmd_live(args) -> None:
    from .capture import LiveSource

    _run_capture(args, LiveSource(args.iface, args.bpf), f"live-{args.iface}")


def cmd_wsl(args) -> None:
    from .capture import WslTcpdumpSource

    _run_capture(args, WslTcpdumpSource(args.iface, args.bpf, args.distro), f"wsl-{args.iface}")


def cmd_evaluate(args) -> None:
    from . import queries
    from .evaluation import evaluate, format_report, load_labels

    cfg = _cfg(args)
    with closing(queries.connect(args.db)) as conn:
        labels = load_labels(args.labels)
        start, end = queries.capture_range(conn)
        alerts = queries.alerts(conn, limit=1_000_000)
        families = ["rule", "stat"] if args.family == "all" else [args.family]
        results = [evaluate(alerts, labels, cfg["evaluation"], fam, start, end) for fam in families]
        for res in results:
            print(format_report(res))
            print()
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(results, fh, indent=2)
            print(f"Wrote {args.json}")


def cmd_sweep(args) -> None:
    from .evaluation import load_labels
    from .sweep import load_records, parse_grid, run_sweep

    cfg = _cfg(args)
    grid = parse_grid(args.param)
    print(f"Parsing {args.pcap} ...", flush=True)
    records = load_records(args.pcap, cfg)
    labels = load_labels(args.labels)
    rows = run_sweep(records, labels, cfg, grid, args.family)
    cols = list(rows[0].keys()) if rows else []
    widths = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    print("  ".join(c.ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r[c]).ljust(widths[c]) for c in cols))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
        print(f"Wrote {args.csv}")


def cmd_show(args) -> None:
    from . import queries

    with closing(queries.connect(args.db)) as conn:
        ov = queries.overview(conn)
        print(f"Capture : {_clock(ov['start'])} -> {_clock(ov['end'])} ({ov['duration']:.1f} s)")
        print(f"Totals  : {ov['packets']} packets, {ov['bytes']} bytes, {ov['flows']} flows")
        print("Flow states: " + ", ".join(f"{k}={v}" for k, v in sorted(ov["flow_states"].items(), key=str)))
        print("Protocols  : " + ", ".join(f"{p['app_proto']} ({p['flows']} flows)" for p in ov["protocols"][:10]))
        print("Top talkers: " + ", ".join(f"{t['host']}" for t in ov["top_talkers"][:5]))
        alerts = queries.alerts(conn, limit=args.limit)
        print(f"\nAlerts ({len(alerts)} shown):")
        for a in alerts:
            print(f"  #{a['id']:<4} {_clock(a['first_ts'])}  {a['rule']:<20} {a['severity']:<7} {a['summary']}")


def cmd_alert(args) -> None:
    from . import queries

    with closing(queries.connect(args.db)) as conn:
        a = queries.alert_detail(conn, args.id)
        if a is None:
            sys.exit(f"error: no alert #{args.id}")
        print(f"Alert #{a['id']}  {a['rule']} ({a['family']})  severity={a['severity']}")
        print(f"Time    : {_clock(a['first_ts'])} -> {_clock(a['last_ts'])}  ({a['hits']} detections)")
        print(f"Hosts   : {a['src']} -> {a['dst']}")
        print(f"Value   : {a['value']} (threshold {a['threshold']}, window {a['window_sec']} s)")
        print(f"Summary : {a['summary']}")
        print("Why:")
        for r in a["reasons"]:
            print(f"  - {r}")
        print(f"Evidence ({len(a['evidence'])} packets):")
        for e in a["evidence"][: args.packets]:
            print(f"  #{e['packet_id']:<8} {datetime.fromtimestamp(e['ts']).strftime('%H:%M:%S.%f')[:-3]}  {e['info']}")
        if len(a["evidence"]) > args.packets:
            print(f"  ... {len(a['evidence']) - args.packets} more (export them with the `export` command)")


def cmd_export(args) -> None:
    from . import queries

    with closing(queries.connect(args.db)) as conn:
        n = queries.export_evidence_pcap(conn, args.alert, args.out)
        if n == 0:
            sys.exit(f"error: alert #{args.alert} has no evidence (or does not exist)")
        print(f"Wrote {n} packets to {args.out}")


def cmd_synth(args) -> None:
    from .synthetic import write

    kwargs = {"seed": args.seed, "duration": args.duration}
    if args.bulk_mb:
        kwargs.update(bulk_at=args.bulk_at, bulk_mbytes=args.bulk_mb)
    n, k = write(args.out, args.labels, **kwargs)
    print(f"Wrote {n} packets to {args.out} and {k} labels to {args.labels}")


def cmd_serve(args) -> None:
    from .web import create_app

    app = create_app(ui_dir=args.ui, cors=args.cors, config_path=args.config, config_overrides=args.set)
    live = app.extensions["analyzer"]["live"]
    sweeps = app.extensions["analyzer"]["sweeps"]
    print(f"Analyzer API on http://{args.host}:{args.port}/api  (Ctrl+C to stop)", flush=True)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: the API has no login; anyone who can reach this address can start captures")
    try:
        app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)
    finally:
        live.shutdown()
        sweeps.shutdown()


def cmd_config(args) -> None:
    print(json.dumps(_cfg(args), indent=2))


def cmd_interfaces(args) -> None:
    from .capture import list_interfaces

    try:
        ifaces = list_interfaces()
    except Exception as exc:
        sys.exit(f"error: cannot list interfaces ({exc}). On Windows, install Npcap.")
    if not ifaces:
        sys.exit("error: no capture interfaces found. On Windows, install Npcap.")
    for i in ifaces:
        mark = "default" if i["default"] else ("" if i["connected"] else "not connected")
        print(f"{i['name']:<36} {i['ip'] or '':<16} {mark:<14} {i['description']}")


# ---------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m analyzer",
                                description="Network traffic analyzer with explainable alerts.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    def cfg_opts(sp):
        sp.add_argument("--config", help="JSON file overriding default settings")
        sp.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                        help="override one setting, e.g. rules.connection_burst.max_attempts=20 (repeatable)")

    def run_opts(sp):
        cfg_opts(sp)
        sp.add_argument("--db", help="results database (default: results/<name>-<time>.db)")
        sp.add_argument("--append", action="store_true", help="add to an existing results database")
        sp.add_argument("--quiet", action="store_true", help="do not print alerts as they happen")

    sp = sub.add_parser("analyze", help="analyze a pcap/pcapng file")
    sp.add_argument("--pcap", required=True)
    sp.add_argument("--labels", help="also evaluate against this labels file")
    sp.add_argument("--family", choices=["rule", "stat", "all"], default="all")
    sp.add_argument("--json", help="write evaluation results to this JSON file")
    run_opts(sp)
    sp.set_defaults(func=cmd_analyze)

    sp = sub.add_parser("live", help="capture live from a local interface (Npcap on Windows, libpcap/root on Linux)")
    sp.add_argument("--iface", required=True, help="interface name (see the `interfaces` command)")
    sp.add_argument("--bpf", help="capture filter, e.g. 'not port 22'")
    sp.add_argument("--duration", type=float, help="stop after this many seconds")
    run_opts(sp)
    sp.set_defaults(func=cmd_live)

    sp = sub.add_parser("wsl", help="capture with tcpdump inside WSL and analyze here")
    sp.add_argument("--iface", required=True, help="interface inside WSL, e.g. the lab bridge")
    sp.add_argument("--distro", help="WSL distribution (default: the default one)")
    sp.add_argument("--bpf", help="capture filter")
    sp.add_argument("--duration", type=float, help="stop after this many seconds")
    run_opts(sp)
    sp.set_defaults(func=cmd_wsl)

    sp = sub.add_parser("evaluate", help="score a results database against labels")
    sp.add_argument("--db", required=True)
    sp.add_argument("--labels", required=True)
    sp.add_argument("--family", choices=["rule", "stat", "all"], default="all")
    sp.add_argument("--json", help="write results to this JSON file")
    cfg_opts(sp)
    sp.set_defaults(func=cmd_evaluate)

    sp = sub.add_parser("sweep", help="replay a pcap under several thresholds and evaluate each")
    sp.add_argument("--pcap", required=True)
    sp.add_argument("--labels", required=True)
    sp.add_argument("--param", action="append", required=True, metavar="KEY=V1,V2,...")
    sp.add_argument("--family", choices=["rule", "stat"], default="rule")
    sp.add_argument("--csv", help="write the table to this CSV file")
    cfg_opts(sp)
    sp.set_defaults(func=cmd_sweep)

    sp = sub.add_parser("show", help="summary and alert list of a results database")
    sp.add_argument("--db", required=True)
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_show)

    sp = sub.add_parser("alert", help="full explanation and evidence of one alert")
    sp.add_argument("--db", required=True)
    sp.add_argument("--id", type=int, required=True)
    sp.add_argument("--packets", type=int, default=20, help="evidence packets to print")
    sp.set_defaults(func=cmd_alert)

    sp = sub.add_parser("export", help="write an alert's evidence packets to a pcap for Wireshark")
    sp.add_argument("--db", required=True)
    sp.add_argument("--alert", type=int, required=True)
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("synth", help="generate a synthetic labelled pcap (for testing without the lab)")
    sp.add_argument("--out", required=True)
    sp.add_argument("--labels", required=True)
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--duration", type=float, default=300.0)
    sp.add_argument("--bulk-mb", type=float, default=0.0, help="add a legitimate download of this many MB")
    sp.add_argument("--bulk-at", type=float, default=100.0, help="seconds into the capture for the download")
    sp.set_defaults(func=cmd_synth)

    sp = sub.add_parser("serve", help="run the web dashboard and its API")
    sp.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    sp.add_argument("--port", type=int, default=5000)
    sp.add_argument("--ui", help="folder with the built UI (default: ui/dist or ui, if present)")
    sp.add_argument("--cors", action="store_true", help="allow other origins (a UI dev server on another port)")
    cfg_opts(sp)
    sp.set_defaults(func=cmd_serve)

    sp = sub.add_parser("config", help="print the effective configuration")
    cfg_opts(sp)
    sp.set_defaults(func=cmd_config)

    sp = sub.add_parser("interfaces", help="list capture interfaces")
    sp.set_defaults(func=cmd_interfaces)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except ValueError as exc:
        sys.exit(f"error: {exc}")
