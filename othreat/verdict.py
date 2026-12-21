

from __future__ import annotations
from .deps import Dict
from .config import OThreatConfig
from .ui import C

# ══════════════════════════════════════════════════════════════════════
#   VERDICT ENGINE
# ══════════════════════════════════════════════════════════════════════

_VERDICT_COLOR: Dict[str, str] = {
    "MALICIOUS":  C.RED + C.BOLD,
    "SUSPICIOUS": C.ORANGE,
    "CLEAN":      C.GREEN,
    "UNKNOWN":    C.DIM + C.WHITE,
    "ERROR":      C.GRAY,
    "SKIPPED":    C.GRAY,
}

_VERDICT_ICON: Dict[str, str] = {
    "MALICIOUS":  "☠",
    "SUSPICIOUS": "⚠",
    "CLEAN":      "✔",
    "UNKNOWN":    "?",
    "ERROR":      "✘",
    "SKIPPED":    "–",
}

def _compute_verdict(report: Dict, cfg: OThreatConfig) -> str:
    vt = report.get("virustotal") or {}
    us = report.get("urlscan")    or {}

    mal_vt  = vt.get("malicious",  0) if isinstance(vt.get("malicious"),  int) else 0
    sus_vt  = vt.get("suspicious", 0) if isinstance(vt.get("suspicious"), int) else 0
    mal_us  = bool(us.get("malicious", False))
    verd_us = str(us.get("verdict", "")).lower()
    score   = us.get("score", 0) if isinstance(us.get("score"), (int, float)) else 0

    if mal_vt >= cfg.vt_threshold or mal_us or "malicious" in verd_us:
        return "MALICIOUS"
    if mal_vt >= cfg.sus_threshold or sus_vt >= 2 or "suspicious" in verd_us or score >= 50:
        return "SUSPICIOUS"
    if vt.get("status") == "NOT_FOUND" and us.get("status") not in ("COMPLETED",):
        return "UNKNOWN"
    if (vt.get("status") == "SUCCESS" and mal_vt == 0) or us.get("status") == "COMPLETED":
        return "CLEAN"
    if vt.get("status") in ("ERROR", "SKIPPED") and us.get("status") in ("ERROR", "SKIPPED", None):
        return "ERROR"
    return "UNKNOWN"
