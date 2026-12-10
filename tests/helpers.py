"""Helpers for building packets/records in tests."""

from __future__ import annotations

import copy
import itertools

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPerror, UDPerror
from scapy.layers.l2 import Ether
from scapy.packet import Padding, Raw

from analyzer.config import DEFAULTS
from analyzer.packet import ensure_scapy_layers, parse_packet

ensure_scapy_layers()
_ids = itertools.count(1)
T0 = 1_700_000_000.0


def cfg(**overrides) -> dict:
    """Copy of the default config; overrides like rules__connection_burst__max_attempts=5."""
    c = copy.deepcopy(DEFAULTS)
    for key, value in overrides.items():
        path = key.split("__")
        node = c
        for k in path[:-1]:
            node = node[k]
        assert path[-1] in node, key
        node[path[-1]] = value
    return c


def frame(t: float, src: str, dst: str, l4, pad: int = 0):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / l4
    if pad:
        p = p / Padding(b"\x00" * pad)
    p = Ether(bytes(p))          # re-dissect from bytes, like a real capture
    p.time = t
    return p


def rec_of(pkt):
    return parse_packet(pkt, next(_ids))


def tcp(t, src, dst, sport, dport, flags, seq=0, ack=0, payload=b"", pad=0):
    l4 = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload:
        l4 = l4 / Raw(payload)
    return rec_of(frame(t, src, dst, l4, pad))


def udp(t, src, dst, sport, dport, payload=b""):
    l4 = UDP(sport=sport, dport=dport)
    if payload:
        l4 = l4 / Raw(payload)
    return rec_of(frame(t, src, dst, l4))


def dns_query(t, src, dst, sport, name):
    return rec_of(frame(t, src, dst, UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=name))))


def icmp_port_unreachable(t, router, victim_src, sport, victim_dst, dport):
    l4 = ICMP(type=3, code=3) / IPerror(src=victim_src, dst=victim_dst) / UDPerror(sport=sport, dport=dport)
    return rec_of(frame(t, router, victim_src, l4))
