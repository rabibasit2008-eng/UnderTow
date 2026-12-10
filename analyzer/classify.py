"""Application-protocol classification of flows.

Two methods, recorded on the flow so the result is explainable:
  payload - a signature matched in the packet contents (strong evidence)
  port    - only the server port matched a well-known service (weak evidence)
A payload match always overrides a port guess; once a flow is payload-classified
(or has shown enough payload packets) it is not examined again.
"""

from __future__ import annotations

from .flows import Flow
from .packet import PacketRecord

PORT_MAP = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 853: "DNS-over-TLS",
    993: "IMAPS", 995: "POP3S", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5060: "SIP",
    5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS",
    8883: "MQTT-TLS",
}

# Services that only run over one transport.
UDP_ONLY = {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 161: "SNMP",
            443: "QUIC", 1900: "SSDP", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR"}
TCP_EXCLUDED = {67, 68, 123, 137, 138, 161, 1900, 5353, 5355}

# TCP states in which the server actually answered (so a port-based guess means something).
ANSWERED_TCP_STATES = {"ESTABLISHED", "MIDSTREAM", "CLOSING", "CLOSED", "RESET"}


def port_guess(proto: str, port: int | None) -> str | None:
    if port is None:
        return None
    if proto == "UDP":
        return UDP_ONLY.get(port)
    if proto == "TCP" and port not in TCP_EXCLUDED:
        return PORT_MAP.get(port)
    return None


HTTP_STARTS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
               b"TRACE ", b"HTTP/1.")
TLS_RECORD_TYPES = {0x14: "change_cipher_spec", 0x15: "alert", 0x16: "handshake", 0x17: "application_data"}
QUIC_VERSIONS = {b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf"}  # QUIC v1, v2

# A flow is examined for payload signatures for at most this many payload-carrying packets.
MAX_PAYLOAD_PACKETS = 6


def _show(data: bytes, n: int = 8) -> str:
    return repr(data[:n])[2:-1]


def match_payload(rec: PacketRecord) -> tuple[str, str] | None:
    """Return (protocol, reason) if the payload matches a known signature."""
    p = rec.payload
    if rec.dns is not None:
        name = {5353: "mDNS", 5355: "LLMNR"}.get(rec.dport) or {5353: "mDNS", 5355: "LLMNR"}.get(rec.sport) or "DNS"
        return name, "payload decodes as a DNS message"
    if not p:
        return None
    if rec.proto == "TCP":
        for start in HTTP_STARTS:
            if p.startswith(start):
                return "HTTP", f"payload starts with '{_show(start)}'"
        if p.startswith(b"SSH-"):
            return "SSH", "payload starts with SSH version banner 'SSH-'"
        if len(p) >= 3 and p[0] in TLS_RECORD_TYPES and p[1] == 0x03 and p[2] <= 0x04:
            return "TLS", f"TLS record header (type {TLS_RECORD_TYPES[p[0]]}, version 3.{p[2]})"
        if len(p) >= 10 and p[0] == 0x10 and b"MQTT" in p[2:12]:
            return "MQTT", "MQTT CONNECT packet"
    elif rec.proto == "UDP":
        if len(p) >= 5 and (p[0] & 0xC0) == 0xC0 and p[1:5] in QUIC_VERSIONS:
            return "QUIC", "QUIC long header with a known version"
        if len(p) >= 48 and 123 in (rec.sport, rec.dport) and (p[0] & 0x38) >> 3 in (3, 4):
            return "NTP", "NTP header (version 3/4) on port 123"
    return None


def classify(flow: Flow, rec: PacketRecord) -> None:
    """Update flow.app_proto / app_method / app_reason using this packet."""
    if flow.app_method == "payload":
        return
    if rec.proto in ("ICMP", "ICMPv6"):
        flow.app_proto, flow.app_method, flow.app_reason = rec.proto, "payload", "ICMP header"
        return
    if (rec.payload or rec.dns is not None) and flow.payload_pkts <= MAX_PAYLOAD_PACKETS:
        hit = match_payload(rec)
        if hit is not None:
            flow.app_proto, flow.app_method, flow.app_reason = hit[0], "payload", hit[1]
            return
    if flow.app_method in (None, "none"):
        # Guess from the port only once a TCP server has answered: a refused scan probe to
        # port 161 says nothing about SNMP being there.
        if flow.proto != "TCP" or flow.state in ANSWERED_TCP_STATES:
            for port in (flow.server_port, flow.client_port):
                name = port_guess(flow.proto, port)
                if name:
                    flow.app_proto, flow.app_method = name, "port"
                    flow.app_reason = f"well-known {flow.proto} port {port} (no payload signature yet)"
                    return
        if flow.app_method is None:
            flow.app_proto, flow.app_method, flow.app_reason = flow.proto, "none", "no signature or known port"
