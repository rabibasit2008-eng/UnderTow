"""Build and remove the isolated lab network inside WSL.

    sudo python3 lab/netlab.py up [--rate-mbit 100] [--delay-ms 1]
    sudo python3 lab/netlab.py status
    sudo python3 lab/netlab.py down
    python3 lab/netlab.py up --dry-run          # print the commands only (no root needed)

Layout: one Linux bridge (labbr, no IP, no route out) and one network namespace per
host (cn-server, cn-client1..3, cn-attacker), each joined to the bridge by a veth pair.
Inside each namespace the interface is called eth0. IPv6 is turned off in the lab so
captures are not filled with router/neighbour discovery noise.

Optional link shaping (tc netem) on every host's eth0: a delay and a rate limit, so
the lab behaves like a real LAN (e.g. a 100 Mbit/s link) instead of an infinitely
fast virtual cable.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labconfig import BRIDGE, FILTERED_PORT, HOSTS, PREFIX_LEN, ns_name  # noqa: E402

INSTALL_HINT = "sudo apt update && sudo apt install -y iproute2 tcpdump iptables"
FORWARD_RULE = ["FORWARD", "-i", BRIDGE, "-o", BRIDGE, "-j", "ACCEPT"]


class Runner:
    """Runs (or, in dry-run mode, prints) commands."""

    def __init__(self, dry_run: bool = False, verbose: bool = False):
        self.dry_run = dry_run
        self.verbose = verbose or dry_run

    def __call__(self, cmd: list[str], check: bool = True) -> bool:
        if self.verbose:
            print("  $ " + " ".join(cmd))
        if self.dry_run:
            return True
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0 and check:
            raise RuntimeError(f"command failed: {' '.join(cmd)}\n{res.stderr.strip()}")
        return res.returncode == 0


def require_root() -> None:
    if os.geteuid() != 0:
        sys.exit("error: this needs root. Run it with sudo, e.g.  sudo python3 lab/netlab.py up")


def missing_tools(tools: list[str]) -> list[str]:
    return [t for t in tools if shutil.which(t) is None]


def in_ns(host: str, cmd: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns_name(host)] + cmd


def _bridge_nf_enabled() -> bool:
    try:
        with open("/proc/sys/net/bridge/bridge-nf-call-iptables") as fh:
            return fh.read().strip() == "1"
    except OSError:
        return False


def lab_exists() -> bool:
    return os.path.exists(f"/sys/class/net/{BRIDGE}")


def setup(run: Runner, rate_mbit: float | None = None, delay_ms: float | None = None) -> list[str]:
    """Create the lab from scratch. Returns a list of warnings."""
    warnings = []
    teardown(run, quiet=True)
    run(["ip", "link", "add", BRIDGE, "type", "bridge"])
    run(["ip", "link", "set", BRIDGE, "up"])
    run(["sysctl", "-q", "-w", f"net.ipv6.conf.{BRIDGE}.disable_ipv6=1"], check=False)

    # If bridged traffic is passed through iptables (br_netfilter, e.g. when Docker is installed)
    # and the FORWARD policy is DROP, the lab hosts could not talk. Allow bridge-internal traffic.
    if run.dry_run or _bridge_nf_enabled():
        if shutil.which("iptables") or run.dry_run:
            run(["iptables", "-I"] + FORWARD_RULE, check=False)
        else:
            warnings.append("bridge netfilter is on but iptables is missing; lab traffic may be blocked")

    for host, ip in HOSTS.items():
        ns = ns_name(host)
        host_end, ns_end = f"v-{host}", f"p-{host}"
        run(["ip", "netns", "add", ns])
        run(["ip", "link", "add", host_end, "type", "veth", "peer", "name", ns_end])
        run(["ip", "link", "set", host_end, "master", BRIDGE])
        run(["ip", "link", "set", host_end, "up"])
        run(["ip", "link", "set", ns_end, "netns", ns])
        run(in_ns(host, ["ip", "link", "set", ns_end, "name", "eth0"]))
        run(in_ns(host, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"]), check=False)
        run(in_ns(host, ["sysctl", "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1"]), check=False)
        run(in_ns(host, ["ip", "addr", "add", f"{ip}/{PREFIX_LEN}", "dev", "eth0"]))
        run(in_ns(host, ["ip", "link", "set", "eth0", "up"]))
        run(in_ns(host, ["ip", "link", "set", "lo", "up"]))
        if rate_mbit or delay_ms:
            netem = ["tc", "qdisc", "add", "dev", "eth0", "root", "netem"]
            if delay_ms:
                netem += ["delay", f"{delay_ms}ms"]
            if rate_mbit:
                netem += ["rate", f"{rate_mbit}mbit"]
            if not run(in_ns(host, netem), check=False):
                warnings.append(f"tc netem failed on {host} (kernel module sch_netem missing?); "
                                "links are not shaped")

    # The server's firewall silently drops one port, so connection attempts to it time out.
    if shutil.which("iptables") or run.dry_run:
        if not run(in_ns("server", ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(FILTERED_PORT),
                                    "-j", "DROP"]), check=False):
            warnings.append(f"could not add the firewall rule for port {FILTERED_PORT}; "
                            "attempts to it will be refused instead of timing out")
    else:
        warnings.append(f"iptables is not installed: port {FILTERED_PORT} will refuse instead of time out "
                        f"(install with: {INSTALL_HINT})")
    return sorted(set(warnings))


def teardown(run: Runner, quiet: bool = False) -> None:
    for host in HOSTS:
        run(["ip", "netns", "del", ns_name(host)], check=False)   # also removes its veth pair
    run(["ip", "link", "del", BRIDGE], check=False)
    if shutil.which("iptables") and not run.dry_run:
        # Remove every copy of our FORWARD rule (there is at most one, unless setup ran twice).
        for _ in range(10):
            if not run(["iptables", "-D"] + FORWARD_RULE, check=False):
                break
    elif run.dry_run:
        run(["iptables", "-D"] + FORWARD_RULE, check=False)
    if not quiet:
        print("Lab removed.")


def status() -> None:
    if not lab_exists():
        print("Lab is down.")
        return
    print(f"Bridge {BRIDGE}: up")
    for host, ip in HOSTS.items():
        ok = subprocess.run(in_ns(host, ["ip", "-4", "-o", "addr", "show", "eth0"]), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
        state = ip if ip in ok.stdout else "MISSING"
        print(f"  {ns_name(host):<12} {state}")


def main() -> None:
    p = argparse.ArgumentParser(description="Isolated lab network for the traffic analyzer.")
    p.add_argument("action", choices=["up", "down", "status"])
    p.add_argument("--rate-mbit", type=float, help="limit every host link to this rate (tc netem)")
    p.add_argument("--delay-ms", type=float, help="add this delay on every host link (tc netem)")
    p.add_argument("--dry-run", action="store_true", help="print the commands without running them")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args()
    run = Runner(dry_run=args.dry_run, verbose=args.verbose)
    if not args.dry_run:
        require_root()
        missing = missing_tools(["ip", "sysctl"] + (["tc"] if args.rate_mbit or args.delay_ms else []))
        if missing:
            sys.exit(f"error: missing tools: {', '.join(missing)}. Install with: {INSTALL_HINT}")
    if args.action == "up":
        for w in setup(run, args.rate_mbit, args.delay_ms):
            print(f"warning: {w}")
        if not args.dry_run:
            status()
    elif args.action == "down":
        teardown(run)
    else:
        status()


if __name__ == "__main__":
    main()
