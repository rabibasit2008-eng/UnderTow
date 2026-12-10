"""Suspicious traffic from the lab attacker. Runs inside the attacker namespace:

    sudo ip netns exec cn-attacker python3 lab/attacks.py port_scan --ports 1-1000 --rate 200 --labels L.jsonl

Attacks (all target the lab server by default):
  port_scan           TCP connect() to every port in --ports at --rate probes/s (a slow rate = stealthy scan)
  failed_connections  --count connection attempts to one --port, --gap seconds apart
                      (port 23: refused with RST; port 3389: firewalled, so they time out)
  brute_force         --count login attempts with wrong passwords on the login service. The TCP
                      connections SUCCEED - only the application says FAILED.
  flood               UDP packets of --size bytes to --port at --pps packets/s for --seconds

Each run appends one ground-truth label (JSON line) to --labels:
  {"id", "type", "attacker", "target", "start", "end", "params", "result"}
start/end are taken from this host's clock right before the first and after the last packet,
which is the same clock tcpdump uses inside WSL.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import selectors
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labconfig import CLOSED_PORT, LOGIN_PORT, LOGIN_USER, SERVER_IP, SINK_PORT  # noqa: E402

IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035}   # 10035 = WSAEWOULDBLOCK


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if a > b:
                a, b = b, a
            ports.extend(range(a, b + 1))
        else:
            ports.append(int(part))
    bad = [x for x in ports if not 0 < x < 65536]
    if bad:
        raise ValueError(f"invalid ports: {bad[:5]}")
    seen = set()
    return [x for x in ports if not (x in seen or seen.add(x))]


def own_ip(target: str) -> str:
    """The source address this host uses to reach `target` (no packet is sent)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((target, 9))
        return s.getsockname()[0]


# ---------------------------------------------------------------------------- attacks
def port_scan(target: str, ports: list[int], rate: float, timeout: float) -> dict:
    """Non-blocking connect() scan: up to `rate` new probes per second, each given `timeout` seconds."""
    sel = selectors.DefaultSelector()
    result = {"open": [], "closed": 0, "filtered": 0, "errors": 0, "probes": 0}
    pending: dict[socket.socket, tuple[int, float]] = {}
    start = time.perf_counter()
    i = 0
    max_pending = 800                         # stay well below the default 1024 open-file limit

    def finish(s: socket.socket, outcome: str, port: int) -> None:
        sel.unregister(s)
        del pending[s]
        s.close()
        if outcome == "open":
            result["open"].append(port)
        else:
            result[outcome] += 1

    while i < len(ports) or pending:
        now = time.perf_counter()
        while i < len(ports) and now >= start + i / rate and len(pending) < max_pending:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            code = s.connect_ex((target, ports[i]))
            result["probes"] += 1
            if code == 0:
                result["open"].append(ports[i])
                s.close()
            elif code in IN_PROGRESS:
                pending[s] = (ports[i], now)
                sel.register(s, selectors.EVENT_WRITE)
            else:
                result["closed" if code == errno.ECONNREFUSED else "errors"] += 1
                s.close()
            i += 1
        next_due = start + i / rate if i < len(ports) else now + 0.05
        wait = max(0.0, min(next_due - time.perf_counter(), 0.05))
        if not pending:                       # nothing in flight: select() with no sockets fails on Windows
            time.sleep(wait)
            continue
        for key, _ in sel.select(timeout=wait):
            s = key.fileobj
            port = pending[s][0]
            err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err == 0:
                finish(s, "open", port)
            elif err in (errno.ECONNREFUSED, 10061):         # 10061 = WSAECONNREFUSED
                finish(s, "closed", port)
            else:
                finish(s, "errors", port)
        now = time.perf_counter()
        for s, (port, t0) in list(pending.items()):
            if now - t0 >= timeout:
                finish(s, "filtered", port)
    sel.close()
    result["open"].sort()
    return result


def failed_connections(target: str, port: int, count: int, gap: float, timeout: float) -> dict:
    result = {"refused": 0, "timeout": 0, "connected": 0, "errors": 0}
    for k in range(count):
        t = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((target, port))
            result["connected"] += 1
        except ConnectionRefusedError:
            result["refused"] += 1
        except socket.timeout:
            result["timeout"] += 1
        except OSError:
            result["errors"] += 1
        finally:
            s.close()
        if k < count - 1:
            time.sleep(max(0.0, gap - (time.time() - t)))
    return result


def brute_force(target: str, port: int, count: int, gap: float, user: str) -> dict:
    result = {"failed": 0, "ok": 0, "errors": 0}
    for k in range(count):
        t = time.time()
        try:
            with socket.create_connection((target, port), timeout=5.0) as s:
                s.recv(256)
                s.sendall(f"LOGIN {user} guess{k:04d}\r\n".encode())
                reply = s.recv(256).decode("ascii", "replace").strip()
            result["ok" if reply == "OK" else "failed"] += 1
        except OSError:
            result["errors"] += 1
        if k < count - 1:
            time.sleep(max(0.0, gap - (time.time() - t)))
    return result


def flood(target: str, port: int, pps: float, seconds: float, size: int) -> dict:
    payload = os.urandom(size)
    total = int(pps * seconds)
    sent = errors = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        start = time.perf_counter()
        while sent + errors < total:
            due = min(total, int((time.perf_counter() - start) * pps) + 1)
            while sent + errors < due:
                try:
                    s.sendto(payload, (target, port))
                    sent += 1
                except OSError:              # e.g. ENOBUFS when the link queue is full
                    errors += 1
            ahead = (sent + errors) / pps - (time.perf_counter() - start)
            if ahead > 0.001:
                time.sleep(ahead)
        elapsed = time.perf_counter() - start
    return {"sent": sent, "send_errors": errors, "elapsed": round(elapsed, 3),
            "achieved_pps": round(sent / elapsed, 1) if elapsed > 0 else None}


# ---------------------------------------------------------------------------- CLI
def main() -> None:
    p = argparse.ArgumentParser(description="Lab attack traffic (writes a ground-truth label).")
    sub = p.add_subparsers(dest="attack", required=True)

    def common(sp):
        sp.add_argument("--target", default=SERVER_IP)
        sp.add_argument("--labels", help="append the label to this JSON-lines file")
        sp.add_argument("--id", help="label id (default: <type>-<time>)")
        sp.add_argument("--type", help="label type (default: the attack name)")

    sp = sub.add_parser("port_scan")
    sp.add_argument("--ports", default="1-1024")
    sp.add_argument("--rate", type=float, default=200.0, help="probes per second")
    sp.add_argument("--timeout", type=float, default=1.0, help="seconds to wait for each probe")
    common(sp)

    sp = sub.add_parser("failed_connections")
    sp.add_argument("--port", type=int, default=CLOSED_PORT)
    sp.add_argument("--count", type=int, default=20)
    sp.add_argument("--gap", type=float, default=0.5, help="seconds between attempts")
    sp.add_argument("--timeout", type=float, default=3.0)
    common(sp)

    sp = sub.add_parser("brute_force")
    sp.add_argument("--port", type=int, default=LOGIN_PORT)
    sp.add_argument("--count", type=int, default=30)
    sp.add_argument("--gap", type=float, default=0.3)
    sp.add_argument("--user", default=LOGIN_USER)
    common(sp)

    sp = sub.add_parser("flood")
    sp.add_argument("--port", type=int, default=SINK_PORT)
    sp.add_argument("--pps", type=float, default=8000.0)
    sp.add_argument("--seconds", type=float, default=5.0)
    sp.add_argument("--size", type=int, default=512, help="UDP payload bytes")
    common(sp)

    args = p.parse_args()
    if getattr(args, "rate", 1) <= 0 or getattr(args, "pps", 1) <= 0:
        sys.exit("error: --rate/--pps must be > 0")
    params = {k: v for k, v in vars(args).items() if k not in ("attack", "target", "labels", "id", "type")}

    start = time.time()
    if args.attack == "port_scan":
        result = port_scan(args.target, parse_ports(args.ports), args.rate, args.timeout)
    elif args.attack == "failed_connections":
        result = failed_connections(args.target, args.port, args.count, args.gap, args.timeout)
    elif args.attack == "brute_force":
        result = brute_force(args.target, args.port, args.count, args.gap, args.user)
    else:
        result = flood(args.target, args.port, args.pps, args.seconds, args.size)
    end = time.time()

    label = {"id": args.id or f"{args.attack}-{int(start)}", "type": args.type or args.attack,
             "attacker": own_ip(args.target), "target": args.target, "start": round(start, 6),
             "end": round(end, 6), "params": params, "result": result}
    line = json.dumps(label)
    if args.labels:
        with open(args.labels, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    print(line, flush=True)


if __name__ == "__main__":
    main()
