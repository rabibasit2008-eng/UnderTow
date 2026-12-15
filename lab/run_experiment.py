"""Run one labelled experiment in the WSL lab:

    sudo python3 lab/run_experiment.py scenarios/mixed.json
    python3 lab/run_experiment.py scenarios/mixed.json --dry-run     # check the plan, no root needed

Steps: build the lab network -> start the server services -> start tcpdump on the lab
bridge -> start the normal clients -> launch each attack at its scheduled time -> stop
everything -> save results in data/experiments/<name>-<time>/:
    capture.pcap    every packet on the lab bridge
    labels.jsonl    one ground-truth line per attack
    scenario.json   the scenario that was run
    run.json        timings, client and server summaries, attack results

Then analyze on Windows:
    python -m analyzer analyze --pcap <dir>\\capture.pcap --labels <dir>\\labels.jsonl

Live demo (the analyzer captures instead of this script):
    sudo python3 lab/netlab.py up --rate-mbit 100 --delay-ms 1      # 1. lab up (WSL)
    python -m analyzer wsl --iface labbr                             # 2. analyzer (Windows)
    sudo python3 lab/run_experiment.py scenarios/mixed.json --live   # 3. traffic (WSL)
--live reuses the running lab (rebuilding it would cut off the analyzer's capture),
does not run tcpdump, and leaves the lab up afterwards.

Scenario file (JSON):
{
  "name": "mixed", "duration": 300, "seed": 1,
  "network": {"rate_mbit": 100, "delay_ms": 1},
  "clients": {"count": 3, "mean_gap": 3.0, "bulk_prob": 0.02, "bulk_mb": 40},
  "attacks": [{"at": 60, "type": "port_scan", "ports": "1-1000", "rate": 200}, ...]
}
Attack keys other than "at" and "type" are passed to attacks.py as --<key> <value>.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(LAB_DIR)
sys.path.insert(0, LAB_DIR)
import netlab  # noqa: E402
from labconfig import BRIDGE, CLIENTS, ns_name  # noqa: E402

ATTACK_TYPES = {"port_scan", "failed_connections", "brute_force", "flood"}
ATTACK_KEYS = {
    "port_scan": {"ports", "rate", "timeout"},
    "failed_connections": {"port", "count", "gap", "timeout"},
    "brute_force": {"port", "count", "gap", "user"},
    "flood": {"port", "pps", "seconds", "size"},
}
COMMON_ATTACK_KEYS = {"at", "type", "label_type", "target"}
SCENARIO_KEYS = {"name", "description", "duration", "seed", "network", "clients", "attacks"}
# Alerts from the same attacker within this many seconds merge into one alert in the analyzer,
# so attacks closer than this cannot be told apart in the evaluation.
ANALYZER_COOLDOWN = 30


# ---------------------------------------------------------------------------- scenario
def load_scenario(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        sc = json.load(fh)
    sc.setdefault("name", os.path.splitext(os.path.basename(path))[0])
    sc.setdefault("seed", 1)
    sc.setdefault("network", {})
    sc.setdefault("clients", {})
    sc.setdefault("attacks", [])
    errors, warnings = [], []
    for key in sc:
        if key not in SCENARIO_KEYS:
            errors.append(f"unknown key {key!r} (allowed: {', '.join(sorted(SCENARIO_KEYS))})")
    if not isinstance(sc.get("duration"), (int, float)) or sc["duration"] <= 0:
        errors.append("'duration' (seconds, > 0) is required")
    for key in sc["network"]:
        if key not in ("rate_mbit", "delay_ms"):
            errors.append(f"network: unknown key {key!r}")
    for key in sc["clients"]:
        if key not in ("count", "mean_gap", "nx_prob", "login_prob", "bulk_prob", "bulk_mb"):
            errors.append(f"clients: unknown key {key!r}")
    if not 0 <= sc["clients"].get("count", len(CLIENTS)) <= len(CLIENTS):
        errors.append(f"clients.count must be 0-{len(CLIENTS)}")
    for n, a in enumerate(sc["attacks"]):
        where = f"attacks[{n}]"
        if a.get("type") not in ATTACK_TYPES:
            errors.append(f"{where}: type must be one of {sorted(ATTACK_TYPES)}")
            continue
        if not isinstance(a.get("at"), (int, float)) or a["at"] < 0:
            errors.append(f"{where}: 'at' (seconds from start) is required")
            continue
        unknown = set(a) - COMMON_ATTACK_KEYS - ATTACK_KEYS[a["type"]]
        if unknown:
            errors.append(f"{where}: unknown keys {sorted(unknown)} for {a['type']}")
        for key in ("rate", "pps", "count", "seconds", "size", "timeout"):
            if key in a and (not isinstance(a[key], (int, float)) or a[key] <= 0):
                errors.append(f"{where}: {key} must be a number > 0")
        if "gap" in a and (not isinstance(a["gap"], (int, float)) or a["gap"] < 0):
            errors.append(f"{where}: gap must be a number >= 0")
        if a["at"] >= sc.get("duration", 0):
            errors.append(f"{where}: starts at {a['at']} s, after the scenario ends")
    starts = sorted(a["at"] for a in sc["attacks"] if isinstance(a.get("at"), (int, float)))
    for x, y in zip(starts, starts[1:]):
        if y - x < ANALYZER_COOLDOWN + 5:
            warnings.append(f"attacks at {x} s and {y} s are less than {ANALYZER_COOLDOWN + 5} s apart; "
                            "the analyzer may merge their alerts")
    if errors:
        raise ValueError("invalid scenario:\n  " + "\n  ".join(errors))
    sc["_warnings"] = warnings
    return sc


def attack_args(a: dict) -> list[str]:
    out = [a["type"]]
    for key, value in a.items():
        if key in ("at", "type"):
            continue
        flag = "--type" if key == "label_type" else f"--{key}"
        out += [flag, str(value)]
    return out


# ---------------------------------------------------------------------------- processes
def in_ns(host: str, cmd: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns_name(host)] + cmd


def py(script: str, *args: str) -> list[str]:
    return [sys.executable, "-u", os.path.join(LAB_DIR, script), *args]


class Proc:
    """A background process whose output is collected by a thread."""

    def __init__(self, name: str, cmd: list[str], dry_run: bool = False):
        self.name, self.cmd, self.lines = name, cmd, []
        self.proc = None
        if dry_run:
            print("  $ " + " ".join(cmd))
            return
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            self.lines.append(line.rstrip())

    def wait_for(self, text: str, timeout: float) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if any(text in line for line in self.lines):
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def stop(self, sig=signal.SIGINT, timeout: float = 10.0) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        self.proc.send_signal(sig)
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()

    def finish(self, timeout: float) -> int | None:
        if self.proc is None:
            return None
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.stop(signal.SIGTERM)
            return self.proc.returncode

    def output(self) -> list[str]:
        if self.proc is not None:
            self._reader.join(timeout=2)
        return self.lines

    def last_json(self):
        for line in reversed(self.output()):
            if line.startswith("{"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    pass
        return None


def sleep_until(t: float) -> None:
    while True:
        left = t - time.time()
        if left <= 0:
            return
        time.sleep(min(left, 0.5))


def win_path(path: str) -> str:
    """/mnt/c/Users/... -> C:\\Users\\... (for the hint printed at the end)."""
    if path.startswith("/mnt/") and len(path) > 6 and path[6] == "/":
        return f"{path[5].upper()}:" + path[6:].replace("/", "\\")
    return path


# ---------------------------------------------------------------------------- main
def run(sc: dict, out_dir: str, dry_run: bool, live: bool, keep_lab: bool, start_delay: float) -> None:
    run_cmd = netlab.Runner(dry_run=dry_run)
    capture = not live
    keep_lab = keep_lab or live
    duration = float(sc["duration"])
    clients_cfg = dict(sc["clients"])
    n_clients = int(clients_cfg.pop("count", len(CLIENTS)))
    pcap = os.path.join(out_dir, "capture.pcap")
    # tcpdump writes to Linux's own disk first: writing packet by packet into a Windows folder
    # (/mnt/c, often OneDrive) is so slow that the kernel drops most packets under load.
    # The finished file is copied into out_dir afterwards.
    pcap_tmp = os.path.join("/var/tmp", f"cnet-{os.path.basename(out_dir)}.pcap")
    labels = os.path.join(out_dir, "labels.jsonl")

    print(f"== Scenario '{sc['name']}': {duration:g} s, {n_clients} clients, {len(sc['attacks'])} attacks")
    for w in sc["_warnings"]:
        print(f"warning: {w}")
    if live and not dry_run and netlab.lab_exists():
        print("Reusing the running lab (its network settings stay as they were set by `netlab.py up`).")
    else:
        if dry_run:
            print("Lab setup:")
        for w in netlab.setup(run_cmd, sc["network"].get("rate_mbit"), sc["network"].get("delay_ms")):
            print(f"warning: {w}")

    procs: list[Proc] = []
    server = tcpdump = None
    try:
        if not dry_run:
            os.makedirs(out_dir, exist_ok=True)
            open(labels, "w").close()
            with open(os.path.join(out_dir, "scenario.json"), "w", encoding="utf-8") as fh:
                json.dump({k: v for k, v in sc.items() if not k.startswith("_")}, fh, indent=2)
        print("Starting servers:" if dry_run else "Starting servers ...", flush=True)
        server = Proc("server", in_ns("server", py("servers.py")), dry_run)
        if not dry_run and not server.wait_for("READY", 10):
            raise RuntimeError("servers did not start:\n" + "\n".join(server.output()))

        if capture:
            print("Starting capture:" if dry_run else f"Capturing on {BRIDGE} -> {pcap}", flush=True)
            # -B: 64 MiB kernel buffer so floods and bulk downloads fit while tcpdump catches up
            tcpdump = Proc("tcpdump", ["tcpdump", "-i", BRIDGE, "-n", "-s", "0", "-B", "65536", "-w", pcap_tmp],
                           dry_run)
            if not dry_run and not tcpdump.wait_for("listening on", 10):
                raise RuntimeError("tcpdump did not start:\n" + "\n".join(tcpdump.output()))
            if not dry_run:
                time.sleep(0.5)
        elif not dry_run:
            print(f"Live mode: no capture here. If the analyzer is not running yet, start it on Windows now:\n"
                  f"  python -m analyzer wsl --iface {BRIDGE}\n"
                  f"Starting traffic in {start_delay:g} s ...", flush=True)
            time.sleep(start_delay)

        t0 = time.time()
        print("Starting clients:" if dry_run else f"Traffic started at {datetime.fromtimestamp(t0):%H:%M:%S}",
              flush=True)
        for k, host in enumerate(CLIENTS[:n_clients]):
            args = ["--duration", f"{duration:g}", "--seed", str(sc["seed"] * 100 + k), "--name", host]
            for key, value in clients_cfg.items():
                args += [f"--{key.replace('_', '-')}", str(value)]
            procs.append(Proc(host, in_ns(host, py("normal.py", *args)), dry_run))

        if dry_run:
            print("Attacks:")
        for k, a in enumerate(sorted(sc["attacks"], key=lambda x: x["at"]), start=1):
            if dry_run:
                print(f"  at {a['at']:>5} s:", end="")
            else:
                sleep_until(t0 + a["at"])
                print(f"  [{time.time() - t0:6.1f} s] {a['type']} {attack_args(a)[1:]}", flush=True)
            cmd = py("attacks.py", *attack_args(a), "--labels", labels, "--id", f"{a['type']}-{k}")
            procs.append(Proc(f"attack-{k}", in_ns("attacker", cmd), dry_run))

        if dry_run:
            print(f"Then wait until {duration:g} s, stop tcpdump and the servers, write {out_dir}")
            return
        sleep_until(t0 + duration)
        print("Waiting for clients and attacks to finish ...", flush=True)
        for p in procs:
            if p.finish(timeout=120) not in (0, None):
                print(f"warning: {p.name} exited with code {p.proc.returncode}: "
                      + " | ".join(p.output()[-3:]))
        time.sleep(1.0)                                   # let the last packets reach the capture
        t1 = time.time()
    finally:
        if tcpdump is not None:
            tcpdump.stop(signal.SIGINT)
            if not dry_run and os.path.exists(pcap_tmp):
                shutil.move(pcap_tmp, pcap)
        if server is not None:
            server.stop(signal.SIGINT)
        for p in procs:
            p.stop(signal.SIGTERM, timeout=3)
        if not keep_lab and not dry_run:
            netlab.teardown(run_cmd, quiet=True)

    summary = {
        "scenario": sc["name"], "start": t0, "end": t1, "duration": round(t1 - t0, 3),
        "capture": os.path.basename(pcap) if capture else None,
        "clients": [p.last_json() for p in procs if p.name in CLIENTS],
        "attacks": [p.last_json() for p in procs if p.name.startswith("attack-")],
        "server": next((line for line in server.output() if line.startswith("servers stopped")), None),
        "tcpdump": [line for line in tcpdump.output() if "packets" in line] if tcpdump else None,
    }
    with open(os.path.join(out_dir, "run.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    n_labels = sum(1 for line in open(labels, encoding="utf-8") if line.strip())
    print(f"\nDone. {n_labels} attack label(s) written. Results in {out_dir}")
    if summary["tcpdump"]:
        print("tcpdump: " + "; ".join(summary["tcpdump"]))
        dropped = next((int(line.split()[0]) for line in summary["tcpdump"] if "dropped by kernel" in line), 0)
        if dropped:
            print(f"WARNING: tcpdump dropped {dropped} packets, so this capture is incomplete. "
                  "Do not use it for results; run the scenario again.")
    if capture:
        print("Analyze on Windows (from the cnet-project folder):")
        print(f'  python -m analyzer analyze --pcap "{win_path(pcap)}" --labels "{win_path(labels)}"')


def main() -> None:
    p = argparse.ArgumentParser(description="Run a labelled lab experiment.")
    p.add_argument("scenario", help="scenario JSON file")
    p.add_argument("--out", help="output folder (default: data/experiments/<name>-<time>)")
    p.add_argument("--live", action="store_true",
                   help="live demo: reuse the running lab, no tcpdump here (the analyzer captures with "
                        "`python -m analyzer wsl`), keep the lab up afterwards")
    p.add_argument("--start-delay", type=float, default=10.0,
                   help="--live: seconds to wait before starting traffic (time to start the analyzer)")
    p.add_argument("--keep-lab", action="store_true", help="leave the lab network up afterwards")
    p.add_argument("--dry-run", action="store_true", help="validate the scenario and print the plan only")
    args = p.parse_args()

    try:
        sc = load_scenario(args.scenario)
    except (OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    out_dir = os.path.abspath(args.out or os.path.join(
        PROJECT_DIR, "data", "experiments", f"{sc['name']}-{datetime.now():%Y%m%d-%H%M%S}"))
    if not args.dry_run:
        netlab.require_root()
        needed = ["ip", "sysctl"] + ([] if args.live else ["tcpdump"])
        if sc["network"]:
            needed.append("tc")
        missing = netlab.missing_tools(needed)
        if missing:
            sys.exit(f"error: missing tools: {', '.join(missing)}. Install with: {netlab.INSTALL_HINT}")
        if shutil.which("iptables") is None:
            print("warning: iptables not found; the firewalled port will refuse instead of time out")
    try:
        run(sc, out_dir, args.dry_run, live=args.live, keep_lab=args.keep_lab, start_delay=args.start_delay)
    except KeyboardInterrupt:
        kept = args.keep_lab or args.live
        sys.exit("\nInterrupted: lab processes stopped" + ("" if kept else " and lab removed") + ".")
    except RuntimeError as exc:
        sys.exit(f"error: {exc}")


if __name__ == "__main__":
    main()
