"""Evaluation of alerts against labelled ground truth.

Labels file: JSON lines (or a JSON list), one labelled suspicious event per entry:
  {"id": "scan-1", "type": "port_scan", "attacker": "10.0.0.66", "target": "10.0.0.2",
   "start": 1700000060.0, "end": 1700000062.5}
`start`/`end` are Unix timestamps (or ISO-8601 strings). `target` may be null.

Metrics (per detector family: "rule" = the three rules, "stat" = statistical detector):
  detection rate   detected events / labelled events. An event is detected when an alert of an
                   expected rule involves its attacker or target and is active during
                   [start, end + grace].
  alert delay      first matching alert time - event start (only alerts that started after the event).
  false alarms     alerts that match no labelled event (any type).
  precision        true alerts / all alerts.
  window FPR       the capture is cut into fixed windows; a window with no labelled activity is
                   "benign". FPR = benign windows containing the start of an alert / benign windows.
"""

from __future__ import annotations

import json
import math
import statistics
from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class Label:
    id: str
    type: str
    attacker: str
    target: str | None
    start: float
    end: float


def _ts(value) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    return datetime.fromisoformat(str(value)).timestamp()


def load_labels(path: str) -> list[Label]:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        return []
    items = json.loads(text) if text.startswith("[") else [json.loads(line) for line in text.splitlines()
                                                            if line.strip()]
    labels = []
    for i, it in enumerate(items):
        start, end = _ts(it["start"]), _ts(it["end"])
        if end < start:
            raise ValueError(f"label {it.get('id', i)}: end is before start")
        labels.append(Label(id=str(it.get("id", i)), type=str(it["type"]), attacker=str(it["attacker"]),
                            target=it.get("target"), start=start, end=end))
    return labels


def _involves(alert: dict, label: Label) -> bool:
    hosts = {label.attacker} | ({label.target} if label.target else set())
    return alert.get("src") in hosts or alert.get("dst") in hosts


def _overlaps(alert: dict, label: Label, grace: float) -> bool:
    return alert["first_ts"] <= label.end + grace and alert["last_ts"] >= label.start


def _stats(values: list[float]) -> dict:
    if not values:
        return {"mean": None, "median": None, "max": None}
    return {"mean": round(statistics.fmean(values), 3), "median": round(statistics.median(values), 3),
            "max": round(max(values), 3)}


def evaluate(alerts: list[dict], labels: list[Label], cfg: dict, family: str,
             capture_start: float | None, capture_end: float | None) -> dict:
    """`alerts` are dicts with rule, family, src, dst, first_ts, last_ts (e.g. from queries.alerts)."""
    grace = float(cfg["grace_seconds"])
    type_rules = cfg["type_rules"]
    alerts = [a for a in alerts if a["family"] == family]

    def expected(label: Label) -> set[str] | None:
        if family == "stat":
            return {"statistical_anomaly"}
        rules = type_rules.get(label.type)
        return set(rules) if rules is not None else None

    per_type: dict[str, dict] = {}
    events = []
    all_delays = []
    for lab in labels:
        rules = expected(lab)
        matches = [a for a in alerts if (rules is None or a["rule"] in rules)
                   and _involves(a, lab) and _overlaps(a, lab, grace)]
        delays = [a["first_ts"] - lab.start for a in matches if a["first_ts"] >= lab.start]
        delay = min(delays) if delays else None
        detected = bool(matches)
        events.append({"id": lab.id, "type": lab.type, "detected": detected,
                       "delay": round(delay, 3) if delay is not None else None,
                       "alert_ids": [a["id"] for a in matches],
                       "expected_rules": sorted(rules) if rules is not None else "any"})
        t = per_type.setdefault(lab.type, {"events": 0, "detected": 0, "delays": []})
        t["events"] += 1
        t["detected"] += int(detected)
        if delay is not None:
            t["delays"].append(delay)
            all_delays.append(delay)

    for t in per_type.values():
        t["detection_rate"] = round(t["detected"] / t["events"], 4) if t["events"] else None
        t["delay"] = _stats(t.pop("delays"))

    # An alert is a true positive if it overlaps any labelled event involving its hosts.
    true_ids = {a["id"] for a in alerts if any(_involves(a, lab) and _overlaps(a, lab, grace) for lab in labels)}
    fp_alerts = [a for a in alerts if a["id"] not in true_ids]
    per_rule: dict[str, dict] = {}
    for a in alerts:
        r = per_rule.setdefault(a["rule"], {"alerts": 0, "false_alarms": 0})
        r["alerts"] += 1
        r["false_alarms"] += int(a["id"] not in true_ids)

    window = _window_fpr(alerts, labels, cfg, capture_start, capture_end)
    duration_h = ((capture_end - capture_start) / 3600) if capture_start is not None and capture_end else None
    n_events = len(labels)
    n_detected = sum(e["detected"] for e in events)
    return {
        "family": family,
        "events": n_events,
        "detected": n_detected,
        "detection_rate": round(n_detected / n_events, 4) if n_events else None,
        "delay": _stats(all_delays),
        "alerts": len(alerts),
        "true_alerts": len(true_ids),
        "false_alarms": len(fp_alerts),
        "precision": round(len(true_ids) / len(alerts), 4) if alerts else None,
        "false_alarms_per_hour": round(len(fp_alerts) / duration_h, 3) if duration_h else None,
        **window,
        "per_type": per_type,
        "per_rule": per_rule,
        "event_results": events,
        "false_alarm_ids": [a["id"] for a in fp_alerts],
    }


def _window_fpr(alerts, labels, cfg, start, end) -> dict:
    if start is None or end is None or end <= start:
        return {"benign_windows": 0, "flagged_benign_windows": 0, "window_fpr": None}
    size = float(cfg["window_seconds"])
    grace = float(cfg["grace_seconds"])
    n = max(int(math.ceil((end - start) / size)), 1)
    benign = flagged = 0
    for i in range(n):
        lo, hi = start + i * size, start + (i + 1) * size
        if any(lab.start < hi and lab.end + grace > lo for lab in labels):
            continue
        benign += 1
        if any(lo <= a["first_ts"] < hi for a in alerts):
            flagged += 1
    return {"benign_windows": benign, "flagged_benign_windows": flagged,
            "window_fpr": round(flagged / benign, 4) if benign else None}


def format_report(result: dict) -> str:
    def pct(x):
        return "-" if x is None else f"{x * 100:.1f}%"

    def sec(x):
        return "-" if x is None else f"{x:.2f} s"

    name = {"rule": "Rule-based detectors", "stat": "Statistical detector"}.get(result["family"], result["family"])
    lines = [
        f"== {name} ==",
        f"Detection rate : {result['detected']}/{result['events']} = {pct(result['detection_rate'])}",
        f"Alert delay    : mean {sec(result['delay']['mean'])}, median {sec(result['delay']['median'])}, "
        f"max {sec(result['delay']['max'])}",
        f"Alerts         : {result['alerts']} total, {result['true_alerts']} true, {result['false_alarms']} false "
        f"(precision {pct(result['precision'])})",
        f"Window FPR     : {result['flagged_benign_windows']}/{result['benign_windows']} benign windows flagged "
        f"= {pct(result['window_fpr'])}",
    ]
    if result["false_alarms_per_hour"] is not None:
        lines.append(f"False alarms/h : {result['false_alarms_per_hour']}")
    if result["per_type"]:
        lines.append("Per event type:")
        lines.append(f"  {'type':<22}{'events':>7}{'detected':>10}{'rate':>9}{'mean delay':>12}")
        for t, v in sorted(result["per_type"].items()):
            lines.append(f"  {t:<22}{v['events']:>7}{v['detected']:>10}{pct(v['detection_rate']):>9}"
                         f"{sec(v['delay']['mean']):>12}")
    if result["per_rule"]:
        lines.append("Per rule:")
        for r, v in sorted(result["per_rule"].items()):
            lines.append(f"  {r:<22} {v['alerts']} alerts, {v['false_alarms']} false")
    missed = [e["id"] for e in result["event_results"] if not e["detected"]]
    if missed:
        lines.append("Missed events: " + ", ".join(missed))
    return "\n".join(lines)
