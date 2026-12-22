

from __future__ import annotations
from .deps import Dict, List, json, os
from .banner import banner
from .history_key import _cipher
from pathlib import Path
from tempfile import NamedTemporaryFile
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


def _read_rows():
    if not os.path.isfile(HISTORY_FILE):
        return []
    with open(HISTORY_FILE, encoding="utf-8") as stream:
        rows = json.load(stream)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid history")
    return rows


def load_history() -> List[Dict]:
    try:
        return _read_rows()
    except (OSError, ValueError):
        warn("Cannot read history. The file was left untouched.")
        return []


def append_history(report: Dict, *, do_vt=True, do_us=True):
    url = report.get("url", "")
    row = {"url": _history_url(url), "verdict": report.get("verdict", ""),
           "timestamp": report.get("timestamp", "")}
    try:
        history = _read_rows()
        # Never create a replacement key for existing encrypted records.
        create = not any("rescan_v1" in item for item in history)
        payload = json.dumps([url, do_vt, do_us]).encode("utf-8")
        row["rescan_v1"] = _cipher(create).encrypt(payload).decode("ascii")
        history.append(row)
        path = Path(HISTORY_FILE)
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                delete=False) as stream:
            temp = Path(stream.name)
            try:
                json.dump(history[-200:], stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
                temp.replace(path)
            finally:
                temp.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError, ImportError):
        warn("History not saved. Check cryptography, permissions and the original history key.")


def _rescan(entry):
    origin = _history_url(entry.get("url", ""))
    if origin == "[REDACTED]":
        warn("Invalid history entry. Use a new URL check.")
        return
    if "rescan_v1" in entry:
        try:
            from cryptography.fernet import InvalidToken
        except ImportError:
            warn("Install cryptography to unlock history.")
            return
        try:
            raw = _cipher(False).decrypt(entry["rescan_v1"].encode("ascii"))
            url, vt, us = json.loads(raw)
            if (not isinstance(url, str) or _history_url(url) != origin
                    or type(vt) is not bool or type(us) is not bool):
                raise ValueError
        except (InvalidToken, OSError, ValueError, TypeError, AttributeError):
            warn("Cannot verify the original URL. No request sent.")
            return
    else:
        # Older records may contain only an origin. Never guess the missing path.
        from getpass import getpass
        try:
            url = getpass("Enter the full URL for VirusTotal and URLScan (blank cancels): ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not url:
            return
        if _history_url(url) != origin:
            warn("The URL does not match the selected site. No request sent.")
            return
        vt = us = True
    nfo(f"Re-scanning: {origin}")
    from .interactive import _do_full_check
    _do_full_check(url, do_vt=vt, do_us=us)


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
        url = _history_url(h.get("url", ""))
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
            _rescan(entry)
