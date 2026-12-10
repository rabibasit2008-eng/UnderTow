"""Network Traffic Analyzer with Explainable Alerts.

Pipeline: capture -> parse -> flow table -> classifier -> rates -> detectors
-> alert manager (with packet evidence) -> SQLite.
"""

__version__ = "0.1.0"
