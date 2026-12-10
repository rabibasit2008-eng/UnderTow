from .base import AlertCandidate, Detector
from .burst import ConnectionBurstDetector
from .failed import FailedConnectionsDetector
from .statistical import StatisticalDetector
from .volume import HighVolumeDetector

RULE_DETECTORS = {
    "connection_burst": ConnectionBurstDetector,
    "failed_connections": FailedConnectionsDetector,
    "high_volume": HighVolumeDetector,
}


def build_detectors(cfg: dict) -> list[Detector]:
    detectors: list[Detector] = []
    for name, cls in RULE_DETECTORS.items():
        rule_cfg = cfg["rules"][name]
        if rule_cfg["enabled"]:
            detectors.append(cls(rule_cfg))
    if cfg["statistical"]["enabled"]:
        detectors.append(StatisticalDetector(cfg["statistical"]))
    return detectors


def cooldowns(cfg: dict) -> dict[str, float]:
    out = {name: float(cfg["rules"][name]["cooldown"]) for name in RULE_DETECTORS}
    out[StatisticalDetector.name] = float(cfg["statistical"]["cooldown"])
    return out


__all__ = ["AlertCandidate", "Detector", "build_detectors", "cooldowns", "RULE_DETECTORS",
           "ConnectionBurstDetector", "FailedConnectionsDetector", "HighVolumeDetector", "StatisticalDetector"]
