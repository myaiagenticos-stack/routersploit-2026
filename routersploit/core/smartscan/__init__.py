"""Smart scan: fingerprint-driven module selection, catch-all baseline
diffing, confidence scoring, and a check-only concurrent scan.

Exports the contract used by the CLI/MCP layers:
``select_modules``, ``baseline_diff``, ``score_finding``, ``scan_target``.
Implementation lives in :mod:`routersploit.core.smartscan.engine`.
"""

from routersploit.core.smartscan.engine import (
    baseline_diff,
    scan_target,
    score_finding,
    select_modules,
)

__all__ = ["select_modules", "baseline_diff", "score_finding", "scan_target"]
