import unittest

from scapy.layers.inet import TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from analyzer.classify import classify
from analyzer.flows import FlowTable
from analyzer.packet import ACK, RST, SYN, parse_packet
from tests.helpers import T0, cfg, dns_query, icmp_port_unreachable, rec_of, tcp, udp

C, S = "10.0.0.1", "10.0.0.2"


class PacketParsing(unittest.TestCase):
    def test_tcp_syn_with_ethernet_padding(self):
        r = tcp(T0, C, S, 40000, 80, "S", seq=123, pad=6)
        self.assertEqual((r.proto, r.src, r.dst, r.sport, r.dport), ("TCP", C, S, 40000, 80))
        self.assertTrue(r.has(SYN) and not r.has(ACK))
        self.assertEqual(r.seq, 123)
        self.assertEqual(r.payload_len, 0, "padding must not count as payload")
        self.assertEqual(r.length, 60)
        self.assertEqual(r.l2, "Ether")
        self.assertEqual(r.flags, "S")

    def test_tcp_payload(self):
        r = tcp(T0, C, S, 40000, 80, "PA", payload=b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(r.payload_len, 18)
        self.assertTrue(r.payload.startswith(b"GET "))

    def test_dns_query(self):
        r = dns_query(T0, C, S, 5555, "example.com")
        self.assertEqual(r.proto, "UDP")
        self.assertIsNotNone(r.dns)
        self.assertEqual(r.dns.qname, "example.com")
        self.assertFalse(r.dns.is_response)
        self.assertIn("DNS query", r.info())

    def test_icmp_error_inner_header(self):
        r = icmp_port_unreachable(T0, S, C, 5555, S, 9999)
        self.assertEqual(r.proto, "ICMP")
        self.assertEqual((r.icmp_type, r.icmp_code), (3, 3))
        self.assertEqual(r.icmp_inner, ("UDP", C, 5555, S, 9999))

    def test_arp_and_ipv6(self):
        a = Ether(bytes(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=C, pdst=S)))
        a.time = T0
        r = parse_packet(a, 1)
        self.assertEqual((r.proto, r.is_ip), ("ARP", False))
        p = Ether(bytes(Ether(dst="02:00:00:00:00:02") / IPv6(src="fe80::1", dst="fe80::2") / TCP(sport=1234, dport=443, flags="S")))
        p.time = T0
        r6 = parse_packet(p, 2)
        self.assertEqual((r6.proto, r6.ip_version, r6.dport), ("TCP", 6, 443))


class FlowTracking(unittest.TestCase):
    def setUp(self):
        self.ft = FlowTable(cfg()["flows"])

    def feed(self, rec):
        return self.ft.process(rec)

    def test_full_handshake_and_close(self):
        f, ev = self.feed(tcp(T0, C, S, 40000, 80, "S", seq=1))
        self.assertEqual([e.kind for e in ev], ["attempt"])
        self.assertEqual((f.client_ip, f.server_port, f.state), (C, 80, "SYN_SENT"))
        f2, ev = self.feed(tcp(T0 + 0.01, S, C, 80, 40000, "SA", seq=9, ack=2))
        self.assertIs(f, f2)
        self.assertEqual([e.kind for e in ev], ["established"])
        self.assertAlmostEqual(f.handshake_rtt, 0.01, places=5)
        self.feed(tcp(T0 + 0.02, C, S, 40000, 80, "FA"))
        self.assertEqual(f.state, "CLOSING")
        self.feed(tcp(T0 + 0.03, S, C, 80, 40000, "FA"))
        self.assertEqual(f.state, "CLOSED")
        self.assertEqual((f.pkts_c2s, f.pkts_s2c), (2, 2))

    def test_refused_connection_emits_failed(self):
        f, _ = self.feed(tcp(T0, C, S, 40000, 23, "S", seq=5))
        _, ev = self.feed(tcp(T0 + 0.001, S, C, 23, 40000, "RA", ack=6))
        self.assertEqual([(e.kind, e.reason) for e in ev], [("failed", "refused")])
        self.assertEqual(f.state, "REJECTED")
        self.assertEqual(len(ev[0].packets), 2, "evidence = SYN + RST")
        self.assertTrue(ev[0].packets[1].has(RST))

    def test_timeout_and_retransmission(self):
        f, _ = self.feed(tcp(T0, C, S, 40000, 135, "S", seq=7))
        self.assertEqual(self.ft.tick(T0 + 2.9), [])
        ev = self.ft.tick(T0 + 3.0)
        self.assertEqual([(e.kind, e.reason) for e in ev], [("failed", "timeout")])
        self.assertEqual(f.state, "TIMEOUT")
        # Retransmitted SYN (same seq) is the same attempt, not a new connection.
        f2, ev = self.feed(tcp(T0 + 3.5, C, S, 40000, 135, "S", seq=7))
        self.assertIs(f2, f)
        self.assertEqual(ev, [])
        self.assertEqual(f.syn_count, 2)
        # A new SYN (different seq) on the same ports is a new connection.
        f3, ev = self.feed(tcp(T0 + 10, C, S, 40000, 135, "S", seq=99))
        self.assertIsNot(f3, f)
        self.assertEqual([e.kind for e in ev], ["ended", "attempt"])

    def test_midstream_orientation_uses_service_port(self):
        f, ev = self.feed(tcp(T0, S, C, 443, 51000, "PA", payload=b"x"))
        self.assertEqual((f.client_ip, f.server_port, f.state, f.orientation), (C, 443, "MIDSTREAM", "ports"))
        self.assertEqual(ev, [], "a flow first seen mid-way is not a new attempt")

    def test_udp_attempt_and_icmp_unreachable(self):
        f, ev = self.feed(udp(T0, C, S, 5555, 9999, b"hi"))
        self.assertEqual([e.kind for e in ev], ["attempt"])
        _, ev = self.feed(icmp_port_unreachable(T0 + 0.001, S, C, 5555, S, 9999))
        self.assertEqual([(e.kind, e.reason) for e in ev], [("failed", "icmp-unreachable")])
        self.assertEqual(f.state, "REJECTED")

    def test_expiry_and_drain(self):
        self.feed(udp(T0, C, S, 5555, 9999, b"hi"))
        self.feed(tcp(T0, C, S, 40001, 80, "S", seq=1))
        self.feed(udp(T0, C, S, 5556, 9998, b"hi"))
        self.ft.tick(T0)                                    # starts the expiry clock
        ev = self.ft.tick(T0 + 4)                           # SYN timeout (3 s)
        self.assertEqual([(e.kind, e.reason) for e in ev], [("failed", "timeout")])
        self.assertEqual(self.ft.tick(T0 + 5), [])          # expiry scan: TIMEOUT lingers 10 s, UDP idle 60 s
        self.assertEqual(len(self.ft), 3)
        ev = self.ft.tick(T0 + 11)                          # TIMEOUT flow's linger is over
        self.assertEqual([e.kind for e in ev], ["ended"])
        self.assertEqual(len(self.ft), 2)
        self.feed(udp(T0 + 30, C, S, 5556, 9998, b"again"))  # keeps the second UDP flow alive
        ev = self.ft.tick(T0 + 61)                          # first UDP flow idle for 61 s
        self.assertEqual([e.kind for e in ev], ["ended"])
        ev = self.ft.drain(T0 + 62)                         # end of capture retires the rest
        self.assertEqual([e.kind for e in ev], ["ended"])
        self.assertEqual(len(self.ft), 0)
        self.assertTrue(all(f.closed for f in self.ft.pop_dirty()))


class Classification(unittest.TestCase):
    def run_flow(self, *recs):
        ft = FlowTable(cfg()["flows"])
        flow = None
        for r in recs:
            flow, _ = ft.process(r)
            classify(flow, r)
        return flow

    def test_payload_signatures(self):
        f = self.run_flow(tcp(T0, C, S, 40000, 8081, "PA", payload=b"GET / HTTP/1.1\r\n"))
        self.assertEqual((f.app_proto, f.app_method), ("HTTP", "payload"))
        f = self.run_flow(tcp(T0, C, S, 40000, 9000, "PA", payload=b"\x16\x03\x01\x00\x10\x01"))
        self.assertEqual((f.app_proto, f.app_method), ("TLS", "payload"))
        f = self.run_flow(tcp(T0, C, S, 40000, 2222, "PA", payload=b"SSH-2.0-OpenSSH"))
        self.assertEqual(f.app_proto, "SSH")
        f = self.run_flow(dns_query(T0, C, S, 5555, "a.lab"))
        self.assertEqual((f.app_proto, f.app_method), ("DNS", "payload"))

    def test_port_guess_only_after_answer(self):
        f = self.run_flow(tcp(T0, C, S, 40000, 161, "S", seq=1), tcp(T0 + .001, S, C, 161, 40000, "RA"))
        self.assertEqual((f.app_proto, f.app_method), ("TCP", "none"))
        f = self.run_flow(tcp(T0, C, S, 40000, 80, "S", seq=1), tcp(T0 + .001, S, C, 80, 40000, "SA"))
        self.assertEqual((f.app_proto, f.app_method), ("HTTP", "port"))
        # payload evidence overrides the port guess
        f = self.run_flow(tcp(T0, C, S, 40000, 80, "S", seq=1), tcp(T0 + .001, S, C, 80, 40000, "SA"),
                          tcp(T0 + .002, C, S, 40000, 80, "PA", payload=b"\x16\x03\x03\x00\x10\x01"))
        self.assertEqual((f.app_proto, f.app_method), ("TLS", "payload"))
        f = self.run_flow(udp(T0, C, S, 5555, 443, b"\x00"))
        self.assertEqual((f.app_proto, f.app_method), ("QUIC", "port"))


if __name__ == "__main__":
    unittest.main()
