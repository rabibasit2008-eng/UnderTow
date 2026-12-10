"""Normal (benign) traffic from one lab client. Runs inside a client namespace:

    sudo ip netns exec cn-client1 python3 lab/normal.py --duration 300 --seed 1

Imitates a person using the network. Each round:
  - a DNS lookup of a lab name (sometimes a mistyped name -> NXDOMAIN)
  - then one of:
      page visit      GET a page plus 1-3 extra resources, each on its own connection (like a browser)
      login           a successful login to the login service (correct password)
      bulk download   GET a large file (a legitimate high-volume transfer)
  - then a random pause (exponential, mean --mean-gap seconds)

All randomness comes from --seed, so a scenario can be repeated exactly.
Prints a JSON summary when done.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnswire  # noqa: E402
from labconfig import (DNS_PORT, HTTP_PORT, LOGIN_PASSWORD, LOGIN_PORT, LOGIN_USER, SERVER_IP,  # noqa: E402
                       ZONE)

TYPO_NAMES = ["ww.lab", "intranet.lb", "fles.lab", "newz.lab", "wiki.lab.lab", "mial.lab"]


def http_get(ip: str, port: int, path: str, timeout: float = 30.0) -> int:
    conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close", "User-Agent": "lab-client"})
        resp = conn.getresponse()
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
        return total
    finally:
        conn.close()


def login(ip: str, port: int, user: str, password: str, timeout: float = 5.0) -> str:
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.recv(256)                                   # banner
        s.sendall(f"LOGIN {user} {password}\r\n".encode())
        return s.recv(256).decode("ascii", "replace").strip()


def main() -> None:
    p = argparse.ArgumentParser(description="Benign client traffic for the lab.")
    p.add_argument("--duration", type=float, required=True, help="seconds to run")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--name", default="client", help="name shown in the summary")
    p.add_argument("--dns-server", default=SERVER_IP)
    p.add_argument("--mean-gap", type=float, default=3.0, help="mean pause between rounds (s)")
    p.add_argument("--nx-prob", type=float, default=0.05, help="chance a lookup is a mistyped name")
    p.add_argument("--login-prob", type=float, default=0.08, help="chance a round is a (successful) login")
    p.add_argument("--bulk-prob", type=float, default=0.02, help="chance a round is a large download")
    p.add_argument("--bulk-mb", type=float, default=40.0, help="size of a large download (MB)")
    p.add_argument("--http-port", type=int, default=HTTP_PORT)
    p.add_argument("--dns-port", type=int, default=DNS_PORT)
    p.add_argument("--login-port", type=int, default=LOGIN_PORT)
    args = p.parse_args()

    rng = random.Random(args.seed)
    stats = {"rounds": 0, "dns_ok": 0, "dns_nx": 0, "dns_timeout": 0, "pages": 0, "resources": 0, "logins": 0,
             "bulk": 0, "bytes": 0, "errors": 0}
    deadline = time.time() + args.duration
    time.sleep(rng.uniform(0, min(2.0, args.mean_gap)))       # clients do not all start at once

    while time.time() < deadline:
        stats["rounds"] += 1
        typo = rng.random() < args.nx_prob
        name = rng.choice(TYPO_NAMES if typo else ZONE)
        try:
            rcode, ips = dnswire.resolve(name, args.dns_server, args.dns_port)
        except socket.timeout:
            stats["dns_timeout"] += 1
            ips, rcode = [], -1
        except OSError:
            stats["errors"] += 1
            ips, rcode = [], -1
        if rcode == dnswire.RCODE_NXDOMAIN:
            stats["dns_nx"] += 1
        elif ips:
            stats["dns_ok"] += 1

        if ips:
            ip = ips[0]
            roll = rng.random()
            try:
                if roll < args.bulk_prob:
                    stats["bytes"] += http_get(ip, args.http_port, f"/file/{int(args.bulk_mb * 1_000_000)}",
                                               timeout=120)
                    stats["bulk"] += 1
                elif roll < args.bulk_prob + args.login_prob:
                    if login(ip, args.login_port, LOGIN_USER, LOGIN_PASSWORD) == "OK":
                        stats["logins"] += 1
                else:
                    stats["bytes"] += http_get(ip, args.http_port, f"/page/{rng.randint(1, 500)}")
                    stats["pages"] += 1
                    for _ in range(rng.randint(1, 3)):
                        time.sleep(rng.uniform(0.01, 0.15))
                        stats["bytes"] += http_get(ip, args.http_port, f"/page/{rng.randint(501, 2000)}")
                        stats["resources"] += 1
            except (OSError, http.client.HTTPException):
                stats["errors"] += 1

        pause = rng.expovariate(1.0 / args.mean_gap) if args.mean_gap > 0 else 0
        time.sleep(max(0.0, min(pause, deadline - time.time())))

    print(json.dumps({"client": args.name, "seed": args.seed, **stats}), flush=True)


if __name__ == "__main__":
    main()
