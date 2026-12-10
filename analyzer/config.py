"""Configuration: every threshold the analyzer uses lives here.

DEFAULTS is the single source of truth. A JSON file and/or ``key.path=value``
overrides can change values; unknown keys are rejected so a typo never silently
falls back to a default.
"""

from __future__ import annotations

import copy
import json
from typing import Any

DEFAULTS: dict[str, Any] = {
    "capture": {
        # Bytes of each packet kept in memory / stored as evidence (headers + some payload).
        "evidence_snaplen": 256,
        # Bytes of payload kept for protocol classification.
        "payload_snaplen": 64,
        # Store a metadata row for every packet in the `packets` table.
        "store_packets": True,
    },
    "flows": {
        # A SYN with no SYN-ACK after this many seconds counts as a failed attempt.
        "syn_timeout": 3.0,
        "tcp_idle_timeout": 120.0,
        "udp_idle_timeout": 60.0,
        "other_idle_timeout": 60.0,
        # Finished flows (closed/reset/failed) stay in memory this long for late packets.
        "terminal_linger": 10.0,
        # How often (seconds) the table is scanned for idle flows.
        "expiry_check_interval": 5.0,
        # Count a new UDP flow as a "connection attempt" for the burst detector.
        "udp_flows_are_attempts": True,
        # Packets per flow kept as evidence (the first N, plus the packet that failed it).
        "evidence_packets_per_flow": 4,
    },
    "rates": {
        "history_seconds": 600,
    },
    "storage": {
        "flush_interval": 1.0,
        "packet_batch": 5000,
    },
    "rules": {
        "connection_burst": {
            "enabled": True,
            "window": 5.0,
            # Trigger if one source makes this many new connection attempts in the window...
            "max_attempts": 40,
            # ...or touches this many distinct ports on a single destination.
            "max_distinct_ports": 15,
            "cooldown": 30.0,
            "evidence_max": 40,
            "severity_high_ratio": 3.0,
        },
        "failed_connections": {
            "enabled": True,
            "window": 30.0,
            # Trigger if this many attempts from one source to one destination fail in the window.
            "max_failures": 8,
            "cooldown": 30.0,
            "evidence_max": 40,
            "severity_high_ratio": 3.0,
        },
        "high_volume": {
            "enabled": True,
            # A host is "over" in a second if it exceeds either limit in that second...
            "bytes_per_sec": 5_000_000,
            "packets_per_sec": 5_000,
            # ...and the rule fires after this many consecutive over-limit seconds.
            "sustain_seconds": 3,
            # "out" = host is sending, "in" = host is receiving.
            "directions": ["out", "in"],
            "cooldown": 30.0,
            "evidence_max": 30,
            "top_flows": 5,
            "severity_high_ratio": 3.0,
        },
    },
    "statistical": {
        "enabled": True,
        # Per-host feature vectors are computed over intervals of this length.
        "interval": 5.0,
        # EWMA smoothing factor for the baseline mean/variance.
        "alpha": 0.1,
        "z_threshold": 4.0,
        # Intervals a host needs before its own baseline is used (else the network-wide one).
        "host_warmup": 6,
        # Host-interval samples the network-wide baseline needs before any alert.
        "global_warmup": 12,
        "cooldown": 30.0,
        "evidence_max": 30,
        # floor: value must also be at least this large; min_std: lower bound on the std-dev
        # so a perfectly flat baseline does not make every tiny change "infinitely" anomalous.
        "features": {
            "new_conns": {"floor": 10, "min_std": 2.0},
            "failures": {"floor": 5, "min_std": 1.0},
            "distinct_targets": {"floor": 10, "min_std": 2.0},
            "bytes_out": {"floor": 1_000_000, "min_std": 50_000.0},
            "pkts_out": {"floor": 1_000, "min_std": 50.0},
        },
    },
    "evaluation": {
        # An alert up to this many seconds after a labelled event ends still counts for it.
        "grace_seconds": 10.0,
        # Window length for the benign-window false-positive rate.
        "window_seconds": 10.0,
        # Which rule-based rules are expected to detect each labelled event type.
        # (The statistical detector is expected to detect every type.)
        "type_rules": {
            "port_scan": ["connection_burst"],
            "slow_scan": ["connection_burst"],
            "connection_burst": ["connection_burst"],
            "failed_connections": ["failed_connections"],
            "brute_force": ["failed_connections"],
            "flood": ["high_volume"],
            "high_volume": ["high_volume"],
        },
    },
}

# Paths under which new keys may be added (user-defined label types).
_OPEN_PATHS = {("evaluation", "type_rules")}


def _merge(base: dict, override: dict, path: tuple[str, ...]) -> None:
    for key, value in override.items():
        here = path + (key,)
        if key not in base:
            if path in _OPEN_PATHS:
                base[key] = copy.deepcopy(value)
                continue
            raise ValueError(f"Unknown config key: {'.'.join(here)}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ValueError(f"Config key {'.'.join(here)} must be an object")
            _merge(base[key], value, here)
        else:
            base[key] = _coerce(base[key], value, here)


def _coerce(old: Any, new: Any, path: tuple[str, ...]) -> Any:
    name = ".".join(path)
    if isinstance(old, bool):
        if not isinstance(new, bool):
            raise ValueError(f"Config key {name} must be true/false")
        return new
    if isinstance(old, (int, float)):
        if isinstance(new, bool) or not isinstance(new, (int, float)):
            raise ValueError(f"Config key {name} must be a number")
        return float(new) if isinstance(old, float) else new
    if isinstance(old, list) and not isinstance(new, list):
        raise ValueError(f"Config key {name} must be a list")
    return new


def parse_override(text: str) -> dict:
    """Turn ``a.b.c=value`` into ``{"a": {"b": {"c": value}}}`` (value parsed as JSON if possible)."""
    if "=" not in text:
        raise ValueError(f"Override must look like key.path=value, got {text!r}")
    path, raw = text.split("=", 1)
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        value = raw
    keys = [k for k in path.strip().split(".") if k]
    if not keys:
        raise ValueError(f"Empty key in override {text!r}")
    out: dict = {}
    cur = out
    for k in keys[:-1]:
        cur = cur.setdefault(k, {})
    cur[keys[-1]] = value
    return out


# Allowed ranges: (low, low_inclusive, high). A value outside them would make a detector
# meaningless or hang it (an interval of 0 never advances), so it is rejected up front.
_POSITIVE = (0, False, None)
_NON_NEGATIVE = (0, True, None)
_AT_LEAST_ONE = (1, True, None)
RANGES: dict[str, tuple] = {
    "capture.evidence_snaplen": _NON_NEGATIVE, "capture.payload_snaplen": _NON_NEGATIVE,
    "flows.syn_timeout": _POSITIVE, "flows.tcp_idle_timeout": _POSITIVE, "flows.udp_idle_timeout": _POSITIVE,
    "flows.other_idle_timeout": _POSITIVE, "flows.terminal_linger": _NON_NEGATIVE,
    "flows.expiry_check_interval": _POSITIVE, "flows.evidence_packets_per_flow": _NON_NEGATIVE,
    "rates.history_seconds": _AT_LEAST_ONE,
    "storage.flush_interval": _POSITIVE, "storage.packet_batch": _AT_LEAST_ONE,
    "rules.connection_burst.window": _POSITIVE, "rules.connection_burst.max_attempts": _AT_LEAST_ONE,
    "rules.connection_burst.max_distinct_ports": _AT_LEAST_ONE,
    "rules.failed_connections.window": _POSITIVE, "rules.failed_connections.max_failures": _AT_LEAST_ONE,
    "rules.high_volume.bytes_per_sec": _POSITIVE, "rules.high_volume.packets_per_sec": _POSITIVE,
    "rules.high_volume.sustain_seconds": _AT_LEAST_ONE, "rules.high_volume.top_flows": _NON_NEGATIVE,
    "statistical.interval": _POSITIVE, "statistical.alpha": (0, False, 1), "statistical.z_threshold": _POSITIVE,
    "statistical.host_warmup": _AT_LEAST_ONE, "statistical.global_warmup": _AT_LEAST_ONE,
    "evaluation.grace_seconds": _NON_NEGATIVE, "evaluation.window_seconds": _POSITIVE,
}
for _rule in ("connection_burst", "failed_connections", "high_volume"):
    RANGES[f"rules.{_rule}.cooldown"] = _NON_NEGATIVE
    RANGES[f"rules.{_rule}.evidence_max"] = _NON_NEGATIVE
    RANGES[f"rules.{_rule}.severity_high_ratio"] = (1, True, None)
RANGES["statistical.cooldown"] = _NON_NEGATIVE
RANGES["statistical.evidence_max"] = _NON_NEGATIVE


def _get(cfg: dict, path: str):
    node = cfg
    for key in path.split("."):
        node = node[key]
    return node


def check(cfg: dict) -> dict:
    """Reject values outside their allowed range (raises ValueError naming the setting)."""
    for path, (low, inclusive, high) in RANGES.items():
        v = _get(cfg, path)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
            raise ValueError(f"Config key {path} must be a number")
        if (v < low) if inclusive else (v <= low):
            raise ValueError(f"Config key {path} must be {'>=' if inclusive else '>'} {low:g}, got {v:g}")
        if high is not None and v > high:
            raise ValueError(f"Config key {path} must be <= {high:g}, got {v:g}")
    for name, feat in cfg["statistical"]["features"].items():
        if not isinstance(feat, dict) or set(feat) != {"floor", "min_std"}:
            raise ValueError(f"statistical.features.{name} must have exactly floor and min_std")
        if feat["floor"] < 0 or feat["min_std"] <= 0:
            raise ValueError(f"statistical.features.{name}: floor must be >= 0 and min_std > 0")
    if not cfg["rules"]["high_volume"]["directions"] or             not set(cfg["rules"]["high_volume"]["directions"]) <= {"in", "out"}:
        raise ValueError("Config key rules.high_volume.directions must list \"in\" and/or \"out\"")
    return cfg


def load_config(path: str | None = None, overrides: list[str] | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            _merge(cfg, json.load(fh), ())
    for text in overrides or []:
        _merge(cfg, parse_override(text), ())
    return check(cfg)


def apply_overrides(cfg: dict, overrides: dict) -> dict:
    """Return a copy of cfg with a nested override dict merged in (used by the sweep)."""
    out = copy.deepcopy(cfg)
    _merge(out, overrides, ())
    return check(out)
