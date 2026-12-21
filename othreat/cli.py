

from __future__ import annotations
from .deps import Any, Dict, Optional, os, sys, time
from .api import APIChecker
from .banner import banner, show_help
from .config import OThreatConfig, _CFG
from .export import save_as_csv, save_as_html, save_as_json, save_as_txt
from .interactive import _check_requests
from .report import print_report
from .ui import C, TOOL_NAME, VERSION, WEBSITE, color
from .ui_helpers import err, nfo, ok
from .verdict import _VERDICT_COLOR

# ══════════════════════════════════════════════════════════════════════
#   CLI ARGUMENT HANDLING
# ══════════════════════════════════════════════════════════════════════

def _parse_cli_args() -> Optional[Dict[str, Any]]:
    args = sys.argv[1:]
    if not args:
        return None

    result: Dict[str, Any] = {
        "mode":     None,
        "url":      None,
        "batch":    None,
        "out":      None,
        "format":   None,
        "vt_only":  False,
        "us_only":  False,
        "no_color": False,
        "config":   None,
    }

    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--help", "-h"):
            banner(); show_help(); sys.exit(0)
        elif a == "--version":
            print(f"{TOOL_NAME} {VERSION}  —  {WEBSITE}"); sys.exit(0)
        elif a in ("--url", "-u"):
            result["url"]  = args[i+1] if i+1 < len(args) else None; i += 1
        elif a in ("--batch", "-b"):
            result["batch"]= args[i+1] if i+1 < len(args) else None; i += 1
        elif a in ("--out", "-o"):
            result["out"]  = args[i+1] if i+1 < len(args) else None; i += 1
        elif a in ("--format", "-f"):
            result["format"]= args[i+1] if i+1 < len(args) else None; i += 1
        elif a == "--vt-only":
            result["vt_only"] = True
        elif a == "--us-only":
            result["us_only"] = True
        elif a == "--no-color":
            result["no_color"] = True
        elif a == "--config":
            result["config"] = args[i+1] if i+1 < len(args) else None; i += 1
        i += 1

    if result["url"] or result["batch"]:
        return result
    return None

def _run_cli(args: Dict[str, Any]):
    global _CFG

    if args.get("config"):
        global CONFIG_FILE
        CONFIG_FILE = args["config"]
        _CFG = OThreatConfig()

    if args.get("out"):
        _CFG.output_dir = args["out"]
        _CFG.auto_save  = False  # we'll save manually

    if not _check_requests():
        sys.exit(1)

    checker = APIChecker(_CFG)
    do_vt   = not args.get("us_only", False)
    do_us   = not args.get("vt_only", False)

    if args.get("url"):
        report = checker.full_check(args["url"], do_vt=do_vt, do_us=do_us)
        print_report(report)
        fmt = args.get("format", "json") or "json"
        out = args.get("out") or _CFG.output_dir
        if fmt == "json":
            p = save_as_json(report, out); ok(f"Saved: {p}")
        elif fmt == "csv":
            p = save_as_csv([report], out); ok(f"Saved: {p}")
        elif fmt == "txt":
            p = save_as_txt(report, out); ok(f"Saved: {p}")
        elif fmt == "html":
            p = save_as_html(report, out); ok(f"Saved: {p}")

    elif args.get("batch"):
        fpath = args["batch"]
        if not os.path.isfile(fpath):
            err(f"File not found: {fpath}"); sys.exit(1)
        with open(fpath, encoding="utf-8", errors="ignore") as f:
            urls = [ln.strip() for ln in f
                    if ln.strip() and not ln.lstrip().startswith("#")]
        nfo(f"Batch scan: {len(urls)} URL(s)")
        reports = []
        for i, url in enumerate(urls, 1):
            nfo(f"[{i}/{len(urls)}]  {url}")
            r = checker.full_check(url, do_vt=do_vt, do_us=do_us)
            reports.append(r)
            v  = r.get("verdict","?")
            vc = _VERDICT_COLOR.get(v, C.WHITE)
            print("       " + color(v, vc))
            time.sleep(1)
        out = args.get("out") or _CFG.output_dir
        fmt = args.get("format","csv") or "csv"
        if fmt == "json":
            for r in reports: save_as_json(r, out)
        elif fmt == "csv":
            p = save_as_csv(reports, out); ok(f"Saved: {p}")
        elif fmt == "txt":
            for r in reports: save_as_txt(r, out)
        elif fmt == "html":
            for r in reports: save_as_html(r, out)
