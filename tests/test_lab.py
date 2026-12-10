"""Lab scripts: DNS wire format, scenario validation, and the servers/clients/attacks on localhost.
(Network namespaces and tcpdump need WSL root and are not exercised here.)"""

import glob
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

LAB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab")
sys.path.insert(0, LAB)

import attacks  # noqa: E402
import dnswire  # noqa: E402
import normal  # noqa: E402
import run_experiment  # noqa: E402
from labconfig import LOGIN_PASSWORD, LOGIN_USER, ZONE  # noqa: E402


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DnsWire(unittest.TestCase):
    def test_query_response_roundtrip(self):
        qid, query = dnswire.build_query("www.lab", qid=4660)
        pid, flags, name, qtype, question = dnswire.parse_query(query)
        self.assertEqual((pid, name, qtype), (4660, "www.lab", dnswire.TYPE_A))
        ok = dnswire.build_response(pid, flags, question, dnswire.RCODE_NOERROR, "10.10.0.2")
        self.assertEqual(dnswire.parse_response(ok, 4660), (0, ["10.10.0.2"]))
        nx = dnswire.build_response(pid, flags, question, dnswire.RCODE_NXDOMAIN, None)
        self.assertEqual(dnswire.parse_response(nx, 4660), (3, []))
        with self.assertRaises(ValueError):
            dnswire.parse_response(ok, 1)          # wrong id

    def test_analyzer_decodes_lab_dns(self):
        from scapy.layers.dns import DNS
        qid, query = dnswire.build_query("files.lab")
        d = DNS(query)
        self.assertEqual(d.qd[0].qname, b"files.lab.")
        _, flags, _, _, question = dnswire.parse_query(query)
        r = DNS(dnswire.build_response(qid, flags, question, 0, "10.10.0.2"))
        self.assertEqual((r.qr, r.ancount, r.an[0].rdata), (1, 1, "10.10.0.2"))


class Scenarios(unittest.TestCase):
    def test_shipped_scenarios_are_valid(self):
        files = glob.glob(os.path.join(os.path.dirname(LAB), "scenarios", "*.json"))
        self.assertGreaterEqual(len(files), 6)
        for f in files:
            sc = run_experiment.load_scenario(f)
            self.assertEqual(sc["_warnings"], [], f)

    def test_invalid_scenarios_rejected(self):
        bad = [
            {"duration": 60, "netwrok": {}},                                       # typo, top level
            {"duration": 60, "attacks": [{"at": 5, "type": "port_scan", "rat": 2}]},
            {"duration": 60, "attacks": [{"at": 5, "type": "flood", "pps": 0}]},
            {"duration": 60, "attacks": [{"at": 70, "type": "flood"}]},             # after the end
            {"duration": 60, "clients": {"count": 9}},
            {"attacks": []},                                                        # no duration
        ]
        with tempfile.TemporaryDirectory() as d:
            for i, sc in enumerate(bad):
                path = os.path.join(d, f"bad{i}.json")
                with open(path, "w") as fh:
                    json.dump(sc, fh)
                with self.assertRaises(ValueError, msg=str(sc)):
                    run_experiment.load_scenario(path)

    def test_attack_args_and_ports(self):
        a = {"at": 1, "type": "port_scan", "ports": "1-3,80", "rate": 5, "label_type": "slow_scan"}
        self.assertEqual(run_experiment.attack_args(a),
                         ["port_scan", "--ports", "1-3,80", "--rate", "5", "--type", "slow_scan"])
        self.assertEqual(attacks.parse_ports("5-3,80,4"), [3, 4, 5, 80])
        with self.assertRaises(ValueError):
            attacks.parse_ports("0-2")


class LocalhostServices(unittest.TestCase):
    """servers.py on 127.0.0.1 with free ports, exercised by the client and attack code."""

    @classmethod
    def setUpClass(cls):
        cls.ports = {"http": free_port(), "dns": free_port(socket.SOCK_DGRAM), "login": free_port(),
                     "sink": free_port(socket.SOCK_DGRAM)}
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", os.path.join(LAB, "servers.py"), "--bind", "127.0.0.1", "--answer-ip", "127.0.0.1",
             "--http-port", str(cls.ports["http"]), "--dns-port", str(cls.ports["dns"]),
             "--login-port", str(cls.ports["login"]), "--sink-port", str(cls.ports["sink"])],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        line = cls.proc.stdout.readline()
        if not line.startswith("READY"):
            cls.tearDownClass()
            raise RuntimeError(f"servers did not start: {line}")

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()
        cls.proc.wait()
        cls.proc.stdout.close()

    def test_dns(self):
        self.assertEqual(dnswire.resolve(ZONE[0], "127.0.0.1", self.ports["dns"]), (0, ["127.0.0.1"]))
        self.assertEqual(dnswire.resolve("nope.lab", "127.0.0.1", self.ports["dns"]), (3, []))

    def test_http_pages_and_files(self):
        size = normal.http_get("127.0.0.1", self.ports["http"], "/page/7")
        self.assertTrue(2_000 <= size <= 40_000, size)
        self.assertEqual(normal.http_get("127.0.0.1", self.ports["http"], "/file/123457"), 123457)

    def test_login_and_brute_force(self):
        self.assertEqual(normal.login("127.0.0.1", self.ports["login"], LOGIN_USER, LOGIN_PASSWORD), "OK")
        self.assertEqual(normal.login("127.0.0.1", self.ports["login"], LOGIN_USER, "wrong"), "FAILED")
        res = attacks.brute_force("127.0.0.1", self.ports["login"], count=4, gap=0.0, user=LOGIN_USER)
        self.assertEqual(res, {"failed": 4, "ok": 0, "errors": 0})

    def test_flood_rate(self):
        res = attacks.flood("127.0.0.1", self.ports["sink"], pps=2000, seconds=0.5, size=64)
        self.assertEqual(res["sent"] + res["send_errors"], 1000)
        self.assertLess(abs(res["elapsed"] - 0.5), 0.2)

    def test_scan_finds_open_ports(self):
        targets = sorted([self.ports["http"], self.ports["login"]])
        res = attacks.port_scan("127.0.0.1", targets, rate=100, timeout=3.0)
        self.assertEqual(res["open"], targets)
        self.assertEqual(res["probes"], 2)


class EngineAndCaptureFixes(unittest.TestCase):
    def test_engine_without_storage_releases_flows(self):
        from analyzer.config import load_config
        from analyzer.engine import Engine
        from tests.helpers import T0, tcp
        e = Engine(load_config(), storage=None)
        for i in range(50):
            e.process_record(tcp(T0 + i, "10.0.0.1", "10.0.0.2", 30000 + i, 80, "S", seq=i))
        e.finish()
        self.assertEqual(len(e.flows.dirty), 0)

    def test_source_that_cannot_start_raises_runtime_error(self):
        from analyzer.capture import PipeSource
        src = PipeSource(["this-command-does-not-exist-xyz"])
        with self.assertRaises(RuntimeError) as ctx:
            for _ in src:
                pass
        self.assertIn("could not start", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
