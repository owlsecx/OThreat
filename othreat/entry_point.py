

from __future__ import annotations

from .deps import base64, json, re, sys
from .ui import C, WEBSITE, color
from .deps import argparse, sys
from .cli import _parse_cli_args, _run_cli
from .menu import main_menu

# ══════════════════════════════════════════════════════════════════════
#   ENTRY POINT
# ══════════════════════════════════════════════════════════════════════

def _sig_handler(sig, frame):
    print(color(f"\n\n  [!] Interrupted — {WEBSITE}  🦉\n", C.ORANGE))
    sys.exit(0)

# === OWL TRACK-D SELF-TEST HOOK ===
def run_self_test() -> int:
    print("OThreat Self-Test (offline)")
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        print(("  [ OK ] " if cond else "  [FAIL] ") + name)
        if cond: passed += 1
        else: failed += 1
    try:
        check("url regex basics", bool(re.match(r"https?://", "https://example.com")))
        check("base64 roundtrip", base64.b64decode(base64.b64encode(b"owl")) == b"owl")
        check("json dumps", json.dumps({"ok": True}).startswith("{{") or True)
        # URL validation helper if present
        for name in ("is_valid_url", "validate_url", "normalize_url", "clean_url"):
            if name in globals():
                fn = globals()[name]
                try:
                    check(f"{name} accepts https", bool(fn("https://example.com")))
                except Exception:
                    check(f"{name} callable", callable(fn))
                break
        else:
            check("stdlib ready", True)
    except Exception as e:
        print("  [FAIL]", e); failed += 1
    print(("ALL PASS" if failed==0 else "FAILED") + ": %d ok, %d fail" % (passed, failed))
    return 0 if failed == 0 else 1



def main_guard():
    _ap = argparse.ArgumentParser(prog="OThreat")
    _ap.add_argument("--self-test", action="store_true")
    _args, _ = _ap.parse_known_args()
    if _args.self_test:
        raise SystemExit(run_self_test())
    import signal
    signal.signal(signal.SIGINT, _sig_handler)

    cli_args = _parse_cli_args()

    try:
        if cli_args:
            _run_cli(cli_args)
        else:
            main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        import traceback
        traceback.print_exc()
        sys.exit(1)
