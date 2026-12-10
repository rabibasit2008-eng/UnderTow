import json
import os
import tempfile
import unittest

from analyzer.config import DEFAULTS, load_config, parse_override
from analyzer.evaluation import Label, evaluate, load_labels

EVAL = DEFAULTS["evaluation"]


class Config(unittest.TestCase):
    def test_override_parsing(self):
        self.assertEqual(parse_override("a.b=3"), {"a": {"b": 3}})
        self.assertEqual(parse_override("a=hello"), {"a": "hello"})
        cfg = load_config(None, ["rules.connection_burst.max_attempts=25", "statistical.enabled=false"])
        self.assertEqual(cfg["rules"]["connection_burst"]["max_attempts"], 25)
        self.assertFalse(cfg["statistical"]["enabled"])
        self.assertEqual(DEFAULTS["rules"]["connection_burst"]["max_attempts"], 40, "defaults untouched")

    def test_rejects_typos_and_wrong_types(self):
        with self.assertRaises(ValueError):
            load_config(None, ["rules.connection_burst.max_atempts=25"])
        with self.assertRaises(ValueError):
            load_config(None, ["rules.connection_burst.max_attempts=lots"])
        with self.assertRaises(ValueError):
            load_config(None, ["statistical.enabled=1"])

    def test_new_label_types_allowed(self):
        cfg = load_config(None, ['evaluation.type_rules.my_attack=["high_volume"]'])
        self.assertEqual(cfg["evaluation"]["type_rules"]["my_attack"], ["high_volume"])


def A(id, rule, src, dst, first, last=None, family="rule"):
    return {"id": id, "rule": rule, "family": family, "src": src, "dst": dst, "first_ts": first,
            "last_ts": first if last is None else last}


class Evaluation(unittest.TestCase):
    labels = [Label("s1", "port_scan", "6.6.6.6", "1.1.1.1", 100.0, 110.0),
              Label("f1", "flood", "6.6.6.6", "1.1.1.1", 200.0, 220.0),
              Label("b1", "brute_force", "7.7.7.7", "1.1.1.1", 300.0, 330.0)]

    def test_metrics(self):
        alerts = [
            A(1, "connection_burst", "6.6.6.6", "1.1.1.1", 102.0),       # detects s1, delay 2
            A(2, "failed_connections", "6.6.6.6", "1.1.1.1", 104.0),     # true alert, but not s1's rule
            A(3, "high_volume", "6.6.6.6", "1.1.1.1", 203.0, 215.0),     # detects f1, delay 3
            A(4, "high_volume", "1.1.1.1", None, 203.0),                 # victim-side alert, also true
            A(5, "connection_burst", "9.9.9.9", None, 50.0),             # false alarm
            A(6, "statistical_anomaly", "6.6.6.6", None, 105.0, family="stat"),
        ]
        r = evaluate(alerts, self.labels, EVAL, "rule", 0.0, 400.0)
        self.assertEqual((r["events"], r["detected"]), (3, 2))
        self.assertAlmostEqual(r["detection_rate"], 2 / 3, places=4)
        self.assertEqual(r["per_type"]["brute_force"]["detected"], 0)
        self.assertEqual(r["delay"]["mean"], 2.5)
        self.assertEqual((r["alerts"], r["true_alerts"], r["false_alarms"]), (5, 4, 1))
        self.assertEqual(r["precision"], 0.8)
        self.assertEqual(r["false_alarm_ids"], [5])
        self.assertEqual(r["per_rule"]["connection_burst"], {"alerts": 2, "false_alarms": 1})
        # 40 windows of 10 s; label windows (incl. 10 s grace): 100-120, 200-230, 300-340 -> 2+3+4 = 9 busy
        self.assertEqual(r["benign_windows"], 31)
        self.assertEqual(r["flagged_benign_windows"], 1)
        s = evaluate(alerts, self.labels, EVAL, "stat", 0.0, 400.0)
        self.assertEqual((s["detected"], s["alerts"], s["false_alarms"]), (1, 1, 0))

    def test_alert_outside_grace_does_not_count(self):
        r = evaluate([A(1, "connection_burst", "6.6.6.6", "1.1.1.1", 121.0)], self.labels[:1], EVAL, "rule",
                     0.0, 200.0)
        self.assertEqual(r["detected"], 0)
        self.assertEqual(r["false_alarms"], 1)

    def test_load_labels_jsonl_and_iso(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.jsonl")
            with open(p, "w") as fh:
                fh.write(json.dumps({"id": "x", "type": "flood", "attacker": "1.2.3.4", "start": 10, "end": 20}) + "\n")
                fh.write(json.dumps({"type": "port_scan", "attacker": "1.2.3.4", "target": "5.6.7.8",
                                     "start": "2026-01-01T00:00:00+00:00", "end": "2026-01-01T00:00:05+00:00"}))
            labs = load_labels(p)
        self.assertEqual(len(labs), 2)
        self.assertEqual(labs[1].end - labs[1].start, 5.0)
        self.assertIsNone(labs[0].target)


if __name__ == "__main__":
    unittest.main()


class ConfigRanges(unittest.TestCase):
    def test_values_that_would_break_a_detector_are_rejected(self):
        from analyzer.config import apply_overrides, load_config

        base = load_config()
        for override in ("statistical.interval=0", "statistical.alpha=0", "statistical.alpha=1.5",
                         "rules.high_volume.bytes_per_sec=0", "rules.high_volume.sustain_seconds=0",
                         "rules.connection_burst.window=-1", "flows.syn_timeout=0",
                         "statistical.features.bytes_out.min_std=0", "evaluation.window_seconds=0"):
            with self.assertRaises(ValueError, msg=override):
                load_config(overrides=[override])
        with self.assertRaises(ValueError):
            apply_overrides(base, {"statistical": {"interval": 0}})
        self.assertEqual(load_config(overrides=["statistical.alpha=1"])["statistical"]["alpha"], 1.0)
