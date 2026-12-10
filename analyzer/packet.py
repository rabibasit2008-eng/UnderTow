"""Turn a captured (scapy) packet into a compact PacketRecord.

Everything after this module works on PacketRecords only, so the analysis
logic does not depend on scapy and can be fed from any capture source.
"""

from __future__ import annotations

from dataclasses import dataclass

# TCP flag bits
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80
_FLAG_LETTERS = ((FIN, "F"), (SYN, "S"), (RST, "R"), (PSH, "P"), (ACK, "A"), (URG, "U"), (ECE, "E"), (CWR, "C"))

DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
ICMP_NAMES = {0: "echo reply", 3: "destination unreachable", 5: "redirect", 8: "echo request", 11: "time exceeded"}
ICMP6_NAMES = {1: "destination unreachable", 3: "time exceeded", 128: "echo request", 129: "echo reply",
               133: "router solicitation", 134: "router advertisement", 135: "neighbor solicitation",
               136: "neighbor advertisement"}


def flags_to_str(flags: int) -> str:
    return "".join(letter for bit, letter in _FLAG_LETTERS if flags & bit)


@dataclass(slots=True)
class DnsInfo:
    is_response: bool
    qname: str | None
    qtype: int | None
    rcode: int
    answers: int


@dataclass(slots=True)
class PacketRecord:
    id: int
    ts: float
    length: int                 # length on the wire
    l2: str                     # first scapy layer name (Ether, Loopback, ...) - needed to rebuild evidence
    raw: bytes                  # first `evidence_snaplen` bytes of the frame
    proto: str                  # TCP, UDP, ICMP, ICMPv6, ARP, IP-<n>, L2
    ip_version: int = 0         # 4, 6, or 0 for non-IP
    src: str | None = None
    dst: str | None = None
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    seq: int | None = None
    payload: bytes = b""        # first `payload_snaplen` bytes of the L4 payload
    payload_len: int = 0
    icmp_type: int | None = None
    icmp_code: int | None = None
    # For ICMP errors: the header of the packet that caused it, (proto, src, sport, dst, dport).
    icmp_inner: tuple | None = None
    dns: DnsInfo | None = None
    flow_id: int | None = None  # filled in by the engine

    @property
    def is_ip(self) -> bool:
        return self.ip_version != 0

    @property
    def flags(self) -> str:
        return flags_to_str(self.tcp_flags) if self.proto == "TCP" else ""

    def has(self, bit: int) -> bool:
        return bool(self.tcp_flags & bit)

    def endpoint(self, side: str) -> str:
        ip, port = (self.src, self.sport) if side == "src" else (self.dst, self.dport)
        if port is None:
            return str(ip)
        return f"[{ip}]:{port}" if self.ip_version == 6 else f"{ip}:{port}"

    def info(self) -> str:
        """One-line human-readable description, used in packet lists and alert evidence."""
        head = f"{self.endpoint('src')} -> {self.endpoint('dst')} {self.proto}"
        if self.proto == "TCP":
            text = f"{head} [{self.flags}] seq={self.seq} len={self.payload_len}"
        elif self.proto == "UDP":
            text = f"{head} len={self.payload_len}"
        elif self.proto in ("ICMP", "ICMPv6"):
            names = ICMP_NAMES if self.proto == "ICMP" else ICMP6_NAMES
            text = f"{head} type={self.icmp_type} code={self.icmp_code}"
            if self.icmp_type in names:
                text += f" ({names[self.icmp_type]})"
            if self.icmp_inner:
                p, s, sp, d, dp = self.icmp_inner
                text += f" about {p} {s}:{sp} -> {d}:{dp}"
        elif self.proto == "ARP":
            text = f"ARP {self.src} -> {self.dst}"
        else:
            text = f"{head} length={self.length}"
        if self.dns is not None:
            d = self.dns
            if d.is_response:
                text += f" | DNS response {DNS_RCODES.get(d.rcode, d.rcode)} {d.qname} answers={d.answers}"
            else:
                text += f" | DNS query type={d.qtype} {d.qname}"
        return text


# --------------------------------------------------------------------------- parsing

_layers = None


def ensure_scapy_layers() -> None:
    """Register scapy's protocol layers and link types.

    Must run before reading any capture: without it scapy's PcapReader does not
    know link type 1 (Ethernet) and returns every packet as raw bytes.
    """
    _load_layers()


def _load_layers():
    global _layers
    if _layers is None:
        import scapy.layers.all  # noqa: F401  (registers link types: Ether, Loopback, Linux cooked, ...)
        from scapy.layers.dns import DNS
        from scapy.layers.inet import ICMP, IP, TCP, UDP, IPerror, TCPerror, UDPerror
        from scapy.layers.inet6 import IPv6, IPerror6
        from scapy.layers.l2 import ARP
        from scapy.packet import Padding

        _layers = {
            "IP": IP, "IPv6": IPv6, "TCP": TCP, "UDP": UDP, "ICMP": ICMP, "ARP": ARP, "DNS": DNS,
            "IPerror": IPerror, "IPerror6": IPerror6, "TCPerror": TCPerror, "UDPerror": UDPerror,
            "Padding": Padding,
        }
    return _layers


def _l4_payload(l4, padding_cls) -> bytes:
    """L4 payload bytes without Ethernet padding."""
    data = bytes(l4.payload)
    pad = l4.getlayer(padding_cls)
    if pad is not None:
        pad_len = len(bytes(pad))
        if pad_len:
            data = data[:-pad_len]
    return data


def _dns_info(dns) -> DnsInfo | None:
    try:
        qname = qtype = None
        qd = dns.qd
        if qd:
            first = qd[0] if isinstance(qd, list) else qd
            name = first.qname
            qname = name.decode("ascii", "replace") if isinstance(name, bytes) else str(name)
            qname = qname.rstrip(".") or "."
            qtype = int(first.qtype)
        answers = dns.ancount if dns.ancount is not None else 0
        return DnsInfo(is_response=bool(dns.qr), qname=qname, qtype=qtype,
                       rcode=int(dns.rcode or 0), answers=int(answers))
    except Exception:  # malformed DNS: keep the packet, drop the DNS details
        return None


def parse_packet(pkt, pid: int, evidence_snaplen: int = 256, payload_snaplen: int = 64) -> PacketRecord:
    """Build a PacketRecord from a scapy packet. Never raises for odd packets."""
    L = _load_layers()
    raw = bytes(pkt)
    wirelen = getattr(pkt, "wirelen", None) or len(raw)
    rec = PacketRecord(id=pid, ts=float(pkt.time), length=int(wirelen), l2=type(pkt).__name__,
                       raw=raw[:evidence_snaplen], proto="L2")

    ip = pkt.getlayer(L["IP"])
    ip6 = None if ip is not None else pkt.getlayer(L["IPv6"])
    if ip is None and ip6 is None:
        arp = pkt.getlayer(L["ARP"])
        if arp is not None:
            rec.proto, rec.src, rec.dst = "ARP", str(arp.psrc), str(arp.pdst)
        return rec

    if ip is not None:
        rec.ip_version, rec.src, rec.dst = 4, str(ip.src), str(ip.dst)
        proto_num = int(ip.proto)
    else:
        rec.ip_version, rec.src, rec.dst = 6, str(ip6.src), str(ip6.dst)
        proto_num = int(ip6.nh)

    tcp = pkt.getlayer(L["TCP"])
    udp = pkt.getlayer(L["UDP"]) if tcp is None else None
    if tcp is not None:
        rec.proto = "TCP"
        rec.sport, rec.dport = int(tcp.sport), int(tcp.dport)
        rec.tcp_flags = int(tcp.flags)
        rec.seq = int(tcp.seq)
        data = _l4_payload(tcp, L["Padding"])
    elif udp is not None:
        rec.proto = "UDP"
        rec.sport, rec.dport = int(udp.sport), int(udp.dport)
        data = _l4_payload(udp, L["Padding"])
    else:
        data = b""
        icmp = pkt.getlayer(L["ICMP"]) if ip is not None else None
        if icmp is not None:
            rec.proto = "ICMP"
            rec.icmp_type, rec.icmp_code = int(icmp.type), int(icmp.code)
        elif ip6 is not None and _icmp6_layer(ip6) is not None:
            layer = _icmp6_layer(ip6)
            rec.proto = "ICMPv6"
            rec.icmp_type, rec.icmp_code = int(layer.type), int(getattr(layer, "code", 0) or 0)
        else:
            rec.proto = f"IP-{proto_num}"
        if rec.proto in ("ICMP", "ICMPv6"):
            rec.icmp_inner = _icmp_inner(pkt, L)

    rec.payload_len = len(data)
    rec.payload = data[:payload_snaplen]

    dns = pkt.getlayer(L["DNS"])
    if dns is not None and rec.proto in ("UDP", "TCP"):
        rec.dns = _dns_info(dns)
    return rec


def _icmp6_layer(ip6):
    layer = ip6.payload
    while layer is not None and layer.name != "NoPayload":
        if type(layer).__name__.startswith("ICMPv6") and hasattr(layer, "type"):
            return layer
        layer = layer.payload
    return None


def _icmp_inner(pkt, L) -> tuple | None:
    inner_ip = pkt.getlayer(L["IPerror"])
    if inner_ip is None:
        inner_ip = pkt.getlayer(L["IPerror6"])
    if inner_ip is None:
        return None
    t = pkt.getlayer(L["TCPerror"])
    u = pkt.getlayer(L["UDPerror"]) if t is None else None
    l4 = t if t is not None else u
    if l4 is None:
        return None
    return ("TCP" if t is not None else "UDP", str(inner_ip.src), int(l4.sport), str(inner_ip.dst), int(l4.dport))
