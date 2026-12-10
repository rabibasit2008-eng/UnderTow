"""Minimal DNS wire format (RFC 1035) for the lab: A-record queries and answers only."""

from __future__ import annotations

import random
import socket
import struct

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_NXDOMAIN = 3


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(f"bad DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode an uncompressed name (queries never use compression). Returns (name, next offset)."""
    labels = []
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        n = data[offset]
        offset += 1
        if n == 0:
            break
        if n >= 64:
            raise ValueError("compressed or invalid label")
        labels.append(data[offset:offset + n].decode("ascii", "replace"))
        offset += n
    return ".".join(labels).lower(), offset


def build_query(name: str, qtype: int = TYPE_A, qid: int | None = None) -> tuple[int, bytes]:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)        # RD=1, one question
    return qid, header + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def parse_query(data: bytes) -> tuple[int, int, str, int, bytes]:
    """Returns (id, flags, name, qtype, raw question section)."""
    if len(data) < 12:
        raise ValueError("short packet")
    qid, flags, qdcount = struct.unpack("!HHH", data[:6])
    if qdcount < 1 or flags & 0x8000:
        raise ValueError("not a query")
    name, off = decode_name(data, 12)
    if off + 4 > len(data):
        raise ValueError("truncated question")
    qtype, _qclass = struct.unpack("!HH", data[off:off + 4])
    return qid, flags, name, qtype, data[12:off + 4]


def build_response(qid: int, query_flags: int, question: bytes, rcode: int, answer_ip: str | None,
                   ttl: int = 60) -> bytes:
    flags = 0x8000 | 0x0400 | (query_flags & 0x0100) | 0x0080 | rcode    # QR, AA, RD copied, RA
    ancount = 1 if answer_ip else 0
    out = struct.pack("!HHHHHH", qid, flags, 1, ancount, 0, 0) + question
    if answer_ip:
        out += struct.pack("!HHHIH", 0xC00C, TYPE_A, CLASS_IN, ttl, 4) + socket.inet_aton(answer_ip)
    return out


def parse_response(data: bytes, expect_id: int) -> tuple[int, list[str]]:
    """Returns (rcode, list of A-record IPs)."""
    if len(data) < 12:
        raise ValueError("short response")
    qid, flags, qdcount, ancount = struct.unpack("!HHHH", data[:8])
    if qid != expect_id or not flags & 0x8000:
        raise ValueError("response does not match the query")
    off = 12
    for _ in range(qdcount):
        _, off = decode_name(data, off)
        off += 4
    ips = []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            _, off = decode_name(data, off)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if rtype == TYPE_A and rdlen == 4:
            ips.append(socket.inet_ntoa(data[off:off + 4]))
        off += rdlen
    return flags & 0x000F, ips


def resolve(name: str, server: str, port: int = 53, timeout: float = 2.0) -> tuple[int, list[str]]:
    """Send one A query over UDP. Returns (rcode, ips); raises socket.timeout if no answer."""
    qid, query = build_query(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (server, port))
        while True:
            data, _ = s.recvfrom(4096)
            try:
                return parse_response(data, qid)
            except ValueError:
                continue    # stray or mismatched packet: keep waiting
