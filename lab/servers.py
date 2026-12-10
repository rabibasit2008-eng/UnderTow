"""Services on the lab server host. Runs inside the server namespace:

    sudo ip netns exec cn-server python3 lab/servers.py

  TCP 80    HTTP: /page/<n> (an HTML page of 2-40 KB), /file/<bytes> (a download of that size)
  UDP 53    DNS: names in labconfig.ZONE -> the server's IP; anything else -> NXDOMAIN
  TCP 2222  login service: "LOGIN <user> <password>" -> OK or FAILED
  UDP 9999  sink: receives and discards (flood target)
  TCP 23    (nothing listens - the kernel refuses with RST)

Ports and the bind address can be changed so the same code can be tested on localhost.
Prints READY once every service is listening; stops on Ctrl+C / SIGTERM.
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnswire  # noqa: E402
from labconfig import (DNS_PORT, HTTP_PORT, LOGIN_PASSWORD, LOGIN_PORT, LOGIN_USER, SERVER_IP,  # noqa: E402
                       SINK_PORT, ZONE)

CHUNK = bytes(range(256)) * 256          # 64 KB block used to build page/file bodies
MAX_FILE = 2_000_000_000


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.counts = {"http": 0, "dns": 0, "dns_nx": 0, "login_ok": 0, "login_failed": 0, "sink_packets": 0}

    def add(self, key: str, n: int = 1) -> None:
        with self.lock:
            self.counts[key] += n


STATS = Stats()


# ---------------------------------------------------------------------------- HTTP
class HttpHandler(BaseHTTPRequestHandler):
    server_version = "LabHTTP/1.0"

    def log_message(self, fmt, *args):      # keep the console quiet
        pass

    def do_GET(self):
        STATS.add("http")
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        try:
            if not parts or parts == ["index.html"]:
                self._send_page(0)
            elif len(parts) == 2 and parts[0] == "page":
                self._send_page(int(parts[1]))
            elif len(parts) == 2 and parts[0] == "file":
                self._send_file(int(parts[1]))
            else:
                self.send_error(404)
        except ValueError:
            self.send_error(400)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_page(self, n: int) -> None:
        size = 2_000 + (n * 7919) % 38_000               # deterministic 2-40 KB
        head = f"<html><head><title>Lab page {n}</title></head><body>".encode()
        body = head + (b"<p>lorem ipsum lab traffic</p>" * (size // 30 + 1))[: max(size - len(head) - 14, 0)]
        body += b"</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, nbytes: int) -> None:
        if not 0 <= nbytes <= MAX_FILE:
            raise ValueError("bad size")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(nbytes))
        self.end_headers()
        left = nbytes
        while left > 0:
            piece = CHUNK[: min(left, len(CHUNK))]
            self.wfile.write(piece)
            left -= len(piece)


# ---------------------------------------------------------------------------- DNS
class DnsHandler(socketserver.BaseRequestHandler):
    answer_ip = SERVER_IP

    def handle(self):
        data, sock = self.request
        try:
            qid, flags, name, qtype, question = dnswire.parse_query(data)
        except ValueError:
            return
        STATS.add("dns")
        if name not in ZONE:
            STATS.add("dns_nx")
            reply = dnswire.build_response(qid, flags, question, dnswire.RCODE_NXDOMAIN, None)
        elif qtype == dnswire.TYPE_A:
            reply = dnswire.build_response(qid, flags, question, dnswire.RCODE_NOERROR, self.answer_ip)
        else:                                    # known name, but we only have A records
            reply = dnswire.build_response(qid, flags, question, dnswire.RCODE_NOERROR, None)
        sock.sendto(reply, self.client_address)


# ---------------------------------------------------------------------------- login
class LoginHandler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(5.0)
        try:
            conn.sendall(b"LAB-LOGIN ready\r\n")
            line = b""
            while not line.endswith(b"\n") and len(line) < 256:
                chunk = conn.recv(256)
                if not chunk:
                    return
                line += chunk
            words = line.decode("ascii", "replace").split()
            if len(words) == 3 and words[0] == "LOGIN" and (words[1], words[2]) == (LOGIN_USER, LOGIN_PASSWORD):
                STATS.add("login_ok")
                conn.sendall(b"OK\r\n")
            else:
                STATS.add("login_failed")
                conn.sendall(b"FAILED\r\n")
        except (socket.timeout, OSError):
            pass


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class ReusableUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class QuietHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def handle_error(self, request, client_address):   # clients that hang up early are normal
        pass


# ---------------------------------------------------------------------------- sink
def run_sink(bind: str, port: int, stop: threading.Event) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.settimeout(0.5)

    def loop():
        n = 0
        while not stop.is_set():
            try:
                s.recvfrom(65535)
                n += 1
            except socket.timeout:
                pass
            except OSError:
                break
            if n >= 1000:
                STATS.add("sink_packets", n)
                n = 0
        STATS.add("sink_packets", n)

    threading.Thread(target=loop, daemon=True).start()
    return s


def main() -> None:
    p = argparse.ArgumentParser(description="Lab server services.")
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--answer-ip", default=SERVER_IP, help="IP returned for known DNS names")
    p.add_argument("--http-port", type=int, default=HTTP_PORT)
    p.add_argument("--dns-port", type=int, default=DNS_PORT)
    p.add_argument("--login-port", type=int, default=LOGIN_PORT)
    p.add_argument("--sink-port", type=int, default=SINK_PORT)
    args = p.parse_args()

    DnsHandler.answer_ip = args.answer_ip
    stop = threading.Event()
    servers = [
        QuietHTTPServer((args.bind, args.http_port), HttpHandler),
        ReusableUDPServer((args.bind, args.dns_port), DnsHandler),
        ReusableTCPServer((args.bind, args.login_port), LoginHandler),
    ]
    sink = run_sink(args.bind, args.sink_port, stop)
    for srv in servers:
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()

    def shutdown(*_):
        stop.set()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    print(f"READY http={args.http_port} dns={args.dns_port} login={args.login_port} sink={args.sink_port}",
          flush=True)
    while not stop.is_set():
        stop.wait(0.5)
    for srv in servers:
        srv.shutdown()
        srv.server_close()
    sink.close()
    print("servers stopped " + " ".join(f"{k}={v}" for k, v in STATS.counts.items()), flush=True)


if __name__ == "__main__":
    main()
