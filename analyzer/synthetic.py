"""Synthetic labelled traffic, crafted packet by packet with scapy.

For offline testing of the analyzer before the real lab exists: it is NOT a
substitute for the lab experiments (real TCP stacks, real timing). Produces a
pcap plus a labels file in the format analyzer.evaluation expects.

Hosts: clients 10.0.0.11-14, server 10.0.0.2 (open: 22, 80, 443), DNS 10.0.0.53,
attacker 10.0.0.66.
"""

from __future__ import annotations

import json
import random

CLIENTS = ["10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"]
SERVER = "10.0.0.2"
DNS_SERVER = "10.0.0.53"
ATTACKER = "10.0.0.66"
OPEN_PORTS = {22, 80, 443}
FILTERED_PORTS = {135, 136, 137, 138, 139}   # no answer at all (firewalled)


class _Builder:
    def __init__(self, seed: int):
        from scapy.layers.dns import DNS, DNSQR, DNSRR
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw

        self.Ether, self.IP, self.TCP, self.UDP, self.Raw = Ether, IP, TCP, UDP, Raw
        self.DNS, self.DNSQR, self.DNSRR = DNS, DNSQR, DNSRR
        self.rng = random.Random(seed)
        self.packets = []

    def _mac(self, ip: str) -> str:
        last = int(ip.split(".")[-1])
        return f"02:00:00:00:00:{last:02x}"

    def emit(self, t: float, src: str, dst: str, l4) -> None:
        pkt = self.Ether(src=self._mac(src), dst=self._mac(dst)) / self.IP(src=src, dst=dst) / l4
        pkt.time = t
        self.packets.append(pkt)

    def tcp(self, t, src, dst, sport, dport, flags, seq=0, ack=0, payload: bytes = b""):
        l4 = self.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        if payload:
            l4 = l4 / self.Raw(payload)
        self.emit(t, src, dst, l4)

    def port(self) -> int:
        return self.rng.randint(32768, 60999)

    # ---------------------------------------------------------------- building blocks
    def tcp_session(self, t, c, s, dport, request: bytes, response: list[bytes], rtt=0.002) -> float:
        cp, x, y = self.port(), self.rng.getrandbits(32), self.rng.getrandbits(32)
        self.tcp(t, c, s, cp, dport, "S", seq=x)
        self.tcp(t + rtt, s, c, dport, cp, "SA", seq=y, ack=x + 1)
        t += rtt * 1.5
        self.tcp(t, c, s, cp, dport, "A", seq=x + 1, ack=y + 1)
        self.tcp(t, c, s, cp, dport, "PA", seq=x + 1, ack=y + 1, payload=request)
        sseq = y + 1
        t += rtt
        for chunk in response:
            self.tcp(t, s, c, dport, cp, "PA", seq=sseq, ack=x + 1 + len(request), payload=chunk)
            sseq += len(chunk)
            t += 0.0005
        cseq = x + 1 + len(request)
        self.tcp(t + rtt, c, s, cp, dport, "FA", seq=cseq, ack=sseq)
        self.tcp(t + rtt * 1.5, s, c, dport, cp, "FA", seq=sseq, ack=cseq + 1)
        self.tcp(t + rtt * 2, c, s, cp, dport, "A", seq=cseq + 1, ack=sseq + 1)
        return t + rtt * 2

    def dns(self, t, c, name: str, rtt=0.003, nxdomain=False) -> float:
        cp, qid = self.port(), self.rng.randint(0, 65535)
        q = self.UDP(sport=cp, dport=53) / self.DNS(id=qid, rd=1, qd=self.DNSQR(qname=name))
        self.emit(t, c, DNS_SERVER, q)
        if nxdomain:
            r = self.DNS(id=qid, qr=1, rd=1, ra=1, rcode=3, qd=self.DNSQR(qname=name))
        else:
            r = self.DNS(id=qid, qr=1, rd=1, ra=1, qd=self.DNSQR(qname=name),
                         an=self.DNSRR(rrname=name, ttl=60, rdata=SERVER))
        self.emit(t + rtt, DNS_SERVER, c, self.UDP(sport=53, dport=cp) / r)
        return t + rtt

    def probe(self, t, a, s, dport, rtt=0.001) -> None:
        """One SYN-scan probe: open -> SYN-ACK then attacker RST; closed -> RST-ACK; filtered -> silence."""
        ap, x = self.port(), self.rng.getrandbits(32)
        self.tcp(t, a, s, ap, dport, "S", seq=x)
        if dport in OPEN_PORTS:
            y = self.rng.getrandbits(32)
            self.tcp(t + rtt, s, a, dport, ap, "SA", seq=y, ack=x + 1)
            self.tcp(t + rtt * 1.5, a, s, ap, dport, "R", seq=x + 1)
        elif dport not in FILTERED_PORTS:
            self.tcp(t + rtt, s, a, dport, ap, "RA", seq=0, ack=x + 1)


def _payload(rng: random.Random, n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def generate(seed: int = 7, duration: float = 300.0, base_ts: float = 1_700_000_000.0,
             scan_at: float | None = 60.0, scan_ports: int = 200,
             failed_at: float | None = 150.0, failed_attempts: int = 15, failed_gap: float = 0.7,
             flood_at: float | None = 240.0, flood_pps: int = 6000, flood_seconds: float = 4.0,
             flood_payload: int = 60, bulk_at: float | None = None, bulk_mbytes: float = 0.0):
    """Return (scapy packets sorted by time, list of label dicts)."""
    b = _Builder(seed)
    rng = b.rng
    labels = []
    sites = ["example.com", "intranet.lab", "files.lab", "news.lab", "mail.lab"]

    # ---- normal traffic: each client browses every 2-6 s
    for c in CLIENTS:
        t = base_ts + rng.uniform(0, 2)
        while t < base_ts + duration:
            name = rng.choice(sites)
            t = b.dns(t, c, name, nxdomain=rng.random() < 0.05)
            kind = rng.random()
            if kind < 0.45:
                body = [_payload(rng, 1400) for _ in range(rng.randint(2, 8))]
                req = f"GET /page{rng.randint(1, 50)} HTTP/1.1\r\nHost: {name}\r\n\r\n".encode()
                b.tcp_session(t + 0.001, c, SERVER, 80, req, [b"HTTP/1.1 200 OK\r\n\r\n"] + body)
            elif kind < 0.9:
                hello = b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + _payload(rng, 160)
                body = [b"\x17\x03\x03\x05\x70" + _payload(rng, 1395) for _ in range(rng.randint(2, 8))]
                b.tcp_session(t + 0.001, c, SERVER, 443, hello, [b"\x16\x03\x03\x00\x5a\x02" + _payload(rng, 89)]
                              + body)
            else:
                b.tcp_session(t + 0.001, c, SERVER, 22, b"SSH-2.0-OpenSSH_9.6\r\n",
                              [b"SSH-2.0-OpenSSH_9.6\r\n", _payload(rng, 600)])
            t += rng.uniform(2.0, 6.0)

    # ---- optional legitimate bulk download (a realistic false-positive source for the volume rule)
    if bulk_at is not None and bulk_mbytes > 0:
        n = int(bulk_mbytes * 1_000_000 / 1400)
        t0 = base_ts + bulk_at
        chunks = [_payload(rng, 1400) for _ in range(min(n, 64))]
        b.tcp_session(t0, CLIENTS[0], SERVER, 80, b"GET /big.iso HTTP/1.1\r\nHost: files.lab\r\n\r\n",
                      [chunks[i % len(chunks)] for i in range(n)])

    # ---- attack 1: SYN port scan
    if scan_at is not None:
        t0 = base_ts + scan_at
        gap = 0.005
        for i, port in enumerate(range(1, scan_ports + 1)):
            b.probe(t0 + i * gap, ATTACKER, SERVER, port)
        labels.append({"id": "scan-1", "type": "port_scan", "attacker": ATTACKER, "target": SERVER,
                       "start": t0, "end": t0 + (scan_ports - 1) * gap})

    # ---- attack 2: repeated failed connections to a closed port (e.g. a misdirected brute force)
    if failed_at is not None:
        t0 = base_ts + failed_at
        for i in range(failed_attempts):
            b.probe(t0 + i * failed_gap, ATTACKER, SERVER, 23)
        labels.append({"id": "failed-1", "type": "failed_connections", "attacker": ATTACKER, "target": SERVER,
                       "start": t0, "end": t0 + (failed_attempts - 1) * failed_gap})

    # ---- attack 3: UDP flood
    if flood_at is not None:
        t0 = base_ts + flood_at
        n = int(flood_pps * flood_seconds)
        payload = _payload(rng, flood_payload)
        sport = b.port()
        for i in range(n):
            b.emit(t0 + i / flood_pps, ATTACKER, SERVER, b.UDP(sport=sport, dport=9999) / b.Raw(payload))
        labels.append({"id": "flood-1", "type": "flood", "attacker": ATTACKER, "target": SERVER,
                       "start": t0, "end": t0 + (n - 1) / flood_pps})

    b.packets.sort(key=lambda p: float(p.time))
    return b.packets, labels


def write(pcap_path: str, labels_path: str, **kwargs) -> tuple[int, int]:
    from scapy.utils import wrpcap

    packets, labels = generate(**kwargs)
    wrpcap(pcap_path, packets)
    with open(labels_path, "w", encoding="utf-8") as fh:
        for lab in labels:
            fh.write(json.dumps(lab) + "\n")
    return len(packets), len(labels)
