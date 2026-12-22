

from __future__ import annotations
from .deps import Dict, List, json, os
from .banner import banner
from .ui import C, HISTORY_FILE, color
from .ui_helpers import clear, nfo, print_header, warn
from .verdict import _VERDICT_COLOR, _VERDICT_ICON

# ══════════════════════════════════════════════════════════════════════
#   HISTORY
# ══════════════════════════════════════════════════════════════════════

def _history_url(value):
    """Keep the origin only. Paths and queries may contain access tokens."""
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        if not host or any(ch in host for ch in ("@", "\\", "%")):
            return "[REDACTED]"
        if ":" in host:
            host = "[" + host + "]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return (parsed.scheme + "://" if parsed.scheme else "") + host + port
    except (ValueError, TypeError, AttributeError):
        return "[REDACTED]"


def load_history() -> List[Dict]:
    if not os.path.isfile(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def append_history(report: Dict):
    history = load_history()
    history.append({
        "url":       _history_url(report.get("url","")),
        "verdict":   report.get("verdict",""),
        "timestamp": report.get("timestamp",""),
    })
    history = history[-200:]  # keep last 200 entries
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)
    except Exception:
        pass

def module_history():
    clear(); banner(compact=True)
    print_header("Scan History")
    print()

    history = load_history()
    if not history:
        warn("No history found.  Run a scan first."); return

    # Show last 20
    view = history[-20:]
    for i, h in enumerate(reversed(view), 1):
        v   = h.get("verdict","?")
        vc  = _VERDICT_COLOR.get(v, C.WHITE)
        ic  = _VERDICT_ICON.get(v,"?")
        ts  = h.get("timestamp","")
        url = h.get("url","")
        print("  " + color(f"{i:>3}.", C.DIM) + "  " +
              color(f"{ic} {v:<12}", vc) +
              color(ts + "  ", C.DIM) +
              color(url[:50], C.WHITE))

    print()
    try:
        action = input(color("  [»] Press Enter to go back, or type a # to re-scan: ",
                             C.YELLOW)).strip()
    except EOFError:
        print()
        action = ""
    if action.isdigit():
        idx = int(action)
        if 1 <= idx <= len(view):
            entry = list(reversed(view))[idx - 1]
            nfo(f"Re-scanning: {entry.get('url','')}")
            from .interactive import _do_full_check  # late import: interactive imports history
            _do_full_check(entry.get("url",""), do_vt=True, do_us=True)
