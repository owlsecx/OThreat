

from __future__ import annotations
from .deps import sys
from .banner import banner, show_help
from .config import _CFG
from .history import module_history
from .interactive import module_batch_check, module_check_url, module_export, module_ip_intel, module_settings
from .ui import C, WEBSITE, color
from .ui_helpers import clear, err, now_str, pause

# ══════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ══════════════════════════════════════════════════════════════════════

def main_menu():
    while True:
        clear()
        banner()

        print(color(f"  {now_str()}", C.DIM))
        print()

        cfg       = _CFG
        vt_status = color("● set", C.GREEN)   if cfg.vt_key else color("● not set", C.RED)
        us_status = color("● set", C.GREEN)   if cfg.us_key else color("● not set", C.RED)
        ab_status = color("● set", C.LGREEN)  if cfg.ab_key else color("● not set", C.GRAY)

        print(color("  VT:", C.DIM) + " " + vt_status +
              color("   URLScan:", C.DIM) + " " + us_status +
              color("   AbuseIPDB:", C.DIM) + " " + ab_status)
        print()

        items = [
            ("1", "Full URL Check  ", "VirusTotal + URLScan.io combined",       C.GREEN),
            ("2", "Batch Scan      ", "Multiple URLs from a text file",          C.CYAN),
            ("3", "VT Only         ", "VirusTotal lookup (fast, no wait)",       C.YELLOW),
            ("4", "URLScan Only    ", "Submit + poll URLScan.io",                C.MAGENTA),
            ("5", "IP/Domain Intel ", "AbuseIPDB reputation check",              C.TEAL),
            ("6", "History         ", "Browse previous scan history",            C.BLUE),
            ("7", "Export Results  ", "Save last results to file",               C.ORANGE),
            ("8", "Settings        ", "API keys, thresholds, output options",    C.PURPLE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr + C.BOLD) + "  " +
                  color(name, C.WHITE) +
                  color("─ " + desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW + C.BOLD) +
              color("  Help            ", C.WHITE) +
              color("─ Full usage guide & API setup", C.DIM))
        print(color("  [0]", C.RED + C.BOLD) +
              color("  Exit", C.WHITE))
        print()
        print(color("─" * 68, C.CYAN))
        print()

        try:
            choice = input(color("  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            return

        if choice == "0":
            print(color(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner()
            show_help()
            pause()
        elif choice == "1":
            module_check_url(do_vt=True,  do_us=True,  label="Full URL Check")
            pause()
        elif choice == "2":
            module_batch_check()
            pause()
        elif choice == "3":
            module_check_url(do_vt=True,  do_us=False, label="VirusTotal Only")
            pause()
        elif choice == "4":
            module_check_url(do_vt=False, do_us=True,  label="URLScan Only")
            pause()
        elif choice == "5":
            module_ip_intel()
            pause()
        elif choice == "6":
            module_history()
            pause()
        elif choice == "7":
            module_export()
            pause()
        elif choice == "8":
            module_settings()
            pause()
        else:
            err("Invalid option — choose 0–8 or H.")
            pause()
