

from __future__ import annotations
from .deps import Any, List, Tuple, datetime, os, threading, time
from .ui import C, color

# ══════════════════════════════════════════════════════════════════════
#   UI HELPERS
# ══════════════════════════════════════════════════════════════════════

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    try:
        input(color("\n  [↩] Press Enter to continue…", C.YELLOW))
    except EOFError:
        print()

def print_header(title: str, width: int = 68):
    print()
    print(color("─" * width, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * width, C.CYAN))

def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 28, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str):
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str):
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str):
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str):
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def dbg(msg: str):
    print("  " + color("[~]", C.GRAY) + "  " + color(msg, C.GRAY))

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val  = input(color("  [»] ", C.YELLOW) +
                     color(f"{label}{hint}: ", C.WHITE)).strip()
    except EOFError:
        print()
        val = ""
    return val if val else default

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:    return max(1, int(raw))
    except: return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except EOFError:
        print()
        raw = ""
    if not raw: return default
    return raw in ("y", "yes", "1", "true")

def _choose_menu(prompt: str, options: List[Tuple[str, str]]) -> str:
    """Display a numbered menu and return the chosen key."""
    print()
    for key, label in options:
        print("  " + color(f"[{key}]", C.YELLOW) + "  " + color(label, C.WHITE))
    print()
    try:
        choice = input(color(f"  [»] {prompt}: ", C.YELLOW)).strip().upper()
    except EOFError:
        print()
        choice = ""
    return choice

def spinner(msg: str, stop_event: threading.Event):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_event.is_set():
        print(f"\r  {color(frames[i % len(frames)], C.CYAN)}  {color(msg, C.DIM + C.WHITE)}",
              end="", flush=True)
        i += 1
        time.sleep(0.1)
    print("\r" + " " * (len(msg) + 12) + "\r", end="", flush=True)

def run_with_spinner(msg: str, fn, *args, **kwargs):
    stop  = threading.Event()
    th    = threading.Thread(target=spinner, args=(msg, stop), daemon=True)
    th.start()
    try:
        result = fn(*args, **kwargs)
    finally:
        stop.set()
        th.join()
    return result

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct   = current / max(total, 1)
    filled = int(width * pct)
    bar   = "█" * filled + "░" * (width - filled)
    return (color("  [", C.CYAN) + color(bar, C.GREEN) + color("]", C.CYAN) +
            color(f" {current}/{total}", C.WHITE) +
            (color(f"  {label}", C.DIM) if label else ""))
