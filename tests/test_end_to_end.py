"""Whole pipeline on a synthetic labelled pcap: file source, pipe source, storage, queries,
evidence export, evaluation and the threshold sweep."""

import os
import shutil
import sys
import tempfile
import unittest

from scapy.utils import rdpcap

from analyzer import queries
from analyzer.capture import PcapFileSource, PipeSource
from analyzer.config import load_config
from analyzer.engine import Engine, run
from analyzer.evaluation import evaluate, load_labels
from analyzer.storage import Storage
from analyzer.sweep import load_records, run_sweep
from analyzer.synthetic import ATTACKER, SERVER, write

SYNTH = dict(seed=3, duration=120.0, scan_at=30.0, scan_ports=60, failed_at=60.0, failed_attempts=12,
             flood_at=95.0, flood_pps=1500, flood_seconds=4.0)
OVERRIDES = ["rules.high_volume.packets_per_sec=1000"]


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="cnet-test-")
        cls.pcap = os.path.join(cls.tmp, "synthetic.pcap")
        cls.labels_path = os.path.join(cls.tmp, "labels.jsonl")
        write(cls.pcap, cls.labels_path, **SYNTH)
        cls.cfg = load_config(None, OVERRIDES)
        cls.db = os.path.join(cls.tmp, "results.db")
        storage = Storage(cls.db)
        cls.engine = run(PcapFileSource(cls.pcap), Engine(cls.cfg, storage))
        storage.close()
        cls.conn = queries.connect(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_storage_contents(self):
        n_pkts = len(rdpcap(self.pcap))
        self.assertEqual(self.engine.packets, n_pkts)
        self.assertEqual(self.engine.parse_errors, 0)
        self.assertEqual(self.engine.non_ip, 0)
        stored = self.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
        self.assertEqual(stored, n_pkts)
        ov = queries.overview(self.conn)
        self.assertEqual(ov["packets"], n_pkts, "every packet belongs to exactly one flow")
        self.assertEqual(ov["flows"], self.engine.flows.total_flows)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM flows WHERE closed = 0").fetchone()[0], 0)
        apps = {p["app_proto"] for p in ov["protocols"]}
        self.assertTrue({"HTTP", "TLS", "DNS"} <= apps, apps)
        ts = queries.timeseries(self.conn)
        self.assertEqual(sum(r["packets"] for r in ts), n_pkts)
        seconds = [r["second"] for r in ts]
        self.assertEqual(seconds, list(range(seconds[0], seconds[-1] + 1)), "one row per second, no gaps")

    def test_alerts_and_evidence(self):
        al = queries.alerts(self.conn)
        rules = {a["rule"] for a in al}
        self.assertEqual(rules, {"connection_burst", "failed_connections", "high_volume", "statistical_anomaly"})
        for a in al:
            self.assertTrue(a["summary"])
            self.assertGreaterEqual(len(a["reasons"]), 2)
            self.assertIn(ATTACKER, (a["src"], a["dst"]))
            detail = queries.alert_detail(self.conn, a["id"])
            self.assertEqual(len(detail["evidence"]), a["evidence_count"])
            self.assertGreater(a["evidence_count"], 0)
        scan = next(a for a in al if a["rule"] == "connection_burst")
        self.assertEqual((scan["src"], scan["dst"]), (ATTACKER, SERVER))
        self.assertEqual(scan["value"], 60)

        out = os.path.join(self.tmp, "evidence.pcap")
        n = queries.export_evidence_pcap(self.conn, scan["id"], out)
        pkts = rdpcap(out)
        self.assertEqual(len(pkts), n)
        self.assertTrue(all(p.haslayer("TCP") for p in pkts))
        self.assertTrue(any(p["IP"].src == ATTACKER and p["TCP"].flags == "S" for p in pkts))

    def test_evaluation_scores(self):
        labels = load_labels(self.labels_path)
        start, end = queries.capture_range(self.conn)
        al = queries.alerts(self.conn)
        rule = evaluate(al, labels, self.cfg["evaluation"], "rule", start, end)
        self.assertEqual(rule["detection_rate"], 1.0)
        self.assertEqual(rule["false_alarms"], 0)
        self.assertEqual(rule["window_fpr"], 0.0)
        self.assertAlmostEqual(rule["per_type"]["flood"]["delay"]["mean"], 3.0, places=2)
        stat = evaluate(al, labels, self.cfg["evaluation"], "stat", start, end)
        self.assertEqual(stat["detection_rate"], 1.0)
        self.assertEqual(stat["false_alarms"], 0)

    def test_pipe_source_matches_file_source(self):
        code = "import shutil, sys; shutil.copyfileobj(open(sys.argv[1], 'rb'), sys.stdout.buffer)"
        src = PipeSource([sys.executable, "-c", code, self.pcap])
        engine = Engine(self.cfg, None)
        for item in src:
            if item is not None:
                engine.process_packet(item)
        engine.finish()
        self.assertEqual(engine.packets, self.engine.packets)
        self.assertEqual([(a.rule, a.first_ts, a.value) for a in engine.alerts.all_alerts],
                         [(a.rule, a.first_ts, a.value) for a in self.engine.alerts.all_alerts])

    def test_pipe_source_reports_failure(self):
        src = PipeSource([sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"])
        with self.assertRaises(RuntimeError) as ctx:
            for _ in src:
                pass
        self.assertIn("boom", str(ctx.exception))

    def test_sweep(self):
        records = load_records(self.pcap, self.cfg)
        labels = load_labels(self.labels_path)
        rows = run_sweep(records, labels, self.cfg,
                         {"rules.connection_burst.max_distinct_ports": [15, 100],
                          "rules.connection_burst.max_attempts": [100]}, "rule")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["detection_rate"], 1.0)
        # With both limits above the 60 scanned ports the scan is only caught by the failure rule,
        # which still counts as a true alert but not as detecting the port_scan event.
        self.assertAlmostEqual(rows[1]["detection_rate"], 2 / 3, places=3)
        self.assertEqual(rows[1]["false_alarms"], 0)


if __name__ == "__main__":
    unittest.main()
