import unittest

from analyzer.engine import Engine
from tests.helpers import T0, cfg, tcp, udp

A, S = "10.0.0.66", "10.0.0.2"
CLIENTS = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]


def alerts(engine, rule=None):
    return [a for a in engine.alerts.all_alerts if rule is None or a.rule == rule]


def no_stat(**kw):
    return cfg(statistical__enabled=False, **kw)


class ConnectionBurst(unittest.TestCase):
    def test_vertical_scan_detected_once_with_final_counts(self):
        e = Engine(no_stat())
        for i, port in enumerate(range(1, 101)):          # 100 ports in 0.5 s
            t = T0 + i * 0.005
            e.process_record(tcp(t, A, S, 40000 + i, port, "S", seq=i))
            e.process_record(tcp(t + 0.001, S, A, port, 40000 + i, "RA"))
        e.finish()
        burst = alerts(e, "connection_burst")
        self.assertEqual(len(burst), 1)
        a = burst[0]
        self.assertEqual((a.src, a.dst), (A, S))
        self.assertAlmostEqual(a.first_ts, T0 + 14 * 0.005, places=6)   # fires on the 15th port
        self.assertEqual(a.value, 100, "catch-up update must report the final port count")
        self.assertEqual(a.details["metric"], "distinct_ports")
        self.assertIn("1-100", " ".join(a.reasons))
        self.assertIn("100 turned away", " ".join(a.reasons))
        self.assertLessEqual(len(a.evidence_ids), 100)
        self.assertGreater(len(a.evidence_ids), 0)

    def test_many_connections_to_one_port(self):
        e = Engine(no_stat(rules__failed_connections__enabled=False))
        for i in range(45):                               # 45 attempts to port 80 within 4.5 s
            e.process_record(tcp(T0 + i * 0.1, A, S, 30000 + i, 80, "S", seq=i))
        e.finish()
        burst = alerts(e, "connection_burst")
        self.assertEqual(len(burst), 1)
        self.assertEqual(burst[0].details["metric"], "attempts")

    def test_normal_browsing_is_quiet(self):
        e = Engine(no_stat())
        for i in range(60):                               # one connection every 2 s per client
            for j, c in enumerate(CLIENTS):
                t = T0 + i * 2 + j * 0.1
                e.process_record(tcp(t, c, S, 30000 + i, 443, "S", seq=i))
                e.process_record(tcp(t + 0.002, S, c, 443, 30000 + i, "SA"))
        e.finish()
        self.assertEqual(alerts(e), [])


class FailedConnections(unittest.TestCase):
    def test_threshold_and_window(self):
        e = Engine(no_stat())
        for i in range(7):                                # 7 failures: below the limit of 8
            e.process_record(tcp(T0 + i, A, S, 30000 + i, 23, "S", seq=i))
            e.process_record(tcp(T0 + i + 0.001, S, A, 23, 30000 + i, "RA"))
        e.process_record(udp(T0 + 40, "10.0.0.11", S, 5000, 53, b"x"))   # let 30 s pass
        e.process_record(tcp(T0 + 41, A, S, 31000, 23, "S", seq=99))
        e.process_record(tcp(T0 + 41.001, S, A, 23, 31000, "RA"))
        e.finish()
        self.assertEqual(alerts(e, "failed_connections"), [], "old failures left the 30 s window")

        e = Engine(no_stat())
        for i in range(10):
            e.process_record(tcp(T0 + i * 0.5, A, S, 30000 + i, 23, "S", seq=i))
            e.process_record(tcp(T0 + i * 0.5 + 0.001, S, A, 23, 30000 + i, "RA"))
        e.finish()
        found = alerts(e, "failed_connections")
        self.assertEqual(len(found), 1)
        self.assertAlmostEqual(found[0].first_ts, T0 + 3.5 + 0.001, places=6)
        self.assertEqual(found[0].value, 10)
        self.assertEqual(found[0].details["reasons"], {"refused": 10})

    def test_timeouts_count_as_failures(self):
        e = Engine(no_stat(rules__connection_burst__enabled=False))
        for i in range(8):
            e.process_record(tcp(T0 + i * 0.2, A, S, 30000 + i, 3389, "S", seq=i))   # never answered
        e.process_record(udp(T0 + 6, "10.0.0.11", S, 5000, 53, b"x"))             # advance the clock
        e.finish()
        found = alerts(e, "failed_connections")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].details["reasons"], {"timeout": 8})


class HighVolume(unittest.TestCase):
    def blast(self, e, seconds, pps, start=0.0):
        for s in range(seconds):
            for k in range(pps):
                e.process_record(udp(T0 + start + s + k / pps, A, S, 4000, 9999, b"\x00" * 10))

    def test_sustained_flood(self):
        c = no_stat(rules__high_volume__packets_per_sec=100, rules__connection_burst__enabled=False)
        e = Engine(c)
        self.blast(e, 4, 150)
        e.process_record(udp(T0 + 6, "10.0.0.11", S, 5000, 53, b"x"))
        e.finish()
        found = alerts(e, "high_volume")
        self.assertEqual(sorted(a.details["direction"] for a in found), ["in", "out"])
        out = next(a for a in found if a.details["direction"] == "out")
        self.assertEqual((out.src, out.dst), (A, S))
        self.assertEqual(out.first_ts, T0 + 3, "fires at the end of the 3rd over-limit second")
        self.assertEqual(out.details["metric"], "packets_per_sec")
        self.assertEqual(out.details["seconds"], 4)

    def test_short_spike_is_ignored(self):
        c = no_stat(rules__high_volume__packets_per_sec=100, rules__connection_burst__enabled=False)
        e = Engine(c)
        self.blast(e, 2, 150)                              # only 2 seconds over the limit
        self.blast(e, 2, 150, start=3.0)                   # gap breaks the streak
        e.process_record(udp(T0 + 8, "10.0.0.11", S, 5000, 53, b"x"))
        e.finish()
        self.assertEqual(alerts(e, "high_volume"), [])


class Statistical(unittest.TestCase):
    def test_learns_baseline_then_flags_spike(self):
        c = cfg(rules__connection_burst__enabled=False, rules__failed_connections__enabled=False,
                rules__high_volume__enabled=False)
        e = Engine(c)
        # 60 s of normal behaviour: each client opens 1 connection per second.
        for sec in range(60):
            for j, cl in enumerate(CLIENTS):
                t = T0 + sec + j * 0.1
                e.process_record(tcp(t, cl, S, 20000 + sec, 80, "S", seq=sec))
                e.process_record(tcp(t + 0.001, S, cl, 80, 20000 + sec, "SA"))
        self.assertEqual(alerts(e), [], "no alerts while learning normal traffic")
        # one client suddenly opens 60 connections in 2 s
        for k in range(60):
            t = T0 + 60 + k / 30
            e.process_record(tcp(t, CLIENTS[0], S, 40000 + k, 80, "S", seq=k))
            e.process_record(tcp(t + 0.001, S, CLIENTS[0], 80, 40000 + k, "SA"))
        e.process_record(udp(T0 + 70, CLIENTS[1], S, 5000, 53, b"x"))
        e.finish()
        found = alerts(e, "statistical_anomaly")
        self.assertEqual(len(found), 1)
        a = found[0]
        self.assertEqual(a.src, CLIENTS[0])
        self.assertEqual(a.details["baseline"], "host")
        feats = {x["feature"] for x in a.details["anomalies"]}
        self.assertIn("new_conns", feats)


if __name__ == "__main__":
    unittest.main()
