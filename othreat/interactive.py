

from __future__ import annotations
from .deps import Dict, List, Optional, os, time
from .api import APIChecker
from .banner import banner
from .config import _CFG, _LAST_RESULTS, _SESSION_HISTORY
from .export import prompt_save_location
from .history import append_history
from .report import print_report
from .ui import C, CONFIG_FILE, TOOL_NAME, VERSION, color
from .ui_helpers import _prompt, _prompt_bool, _prompt_int, clear, err, nfo, now_str, ok, print_header, progress_bar, row, run_with_spinner, section, warn
from .verdict import _VERDICT_COLOR, _VERDICT_ICON

# ══════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES
# ══════════════════════════════════════════════════════════════════════

def _check_requests() -> bool:
    try:
        import requests  # noqa
        return True
    except ImportError:
        err("requests library is not installed.")
        nfo("Install it with:  pip install requests")
        return False

def _do_full_check(url: str, do_vt: bool = True,
                   do_us: bool = True, label: str = "Scan") -> Optional[Dict]:
    global _LAST_RESULTS

    if not url:
        err("No URL provided."); return None
    if not url.startswith(("http://", "https://")):
        warn("URL should begin with http:// or https://")
        if not _prompt_bool("Continue anyway?"):
            return None

    cfg     = _CFG
    checker = APIChecker(cfg)

    if do_vt and not cfg.vt_key:
        warn("VirusTotal API key not set — VT check will be skipped.")
    if do_us and not cfg.us_key:
        warn("URLScan API key not set — URLScan check will be skipped.")

    t0     = time.time()
    report = checker.full_check(url, do_vt=do_vt, do_us=do_us)
    elapsed = time.time() - t0

    _LAST_RESULTS = report
    _SESSION_HISTORY.append(report)
    append_history(report, do_vt=do_vt, do_us=do_us)

    print_report(report)

    section("Metrics")
    row("Duration",  f"{elapsed:.1f}s")
    row("Tool",      f"{TOOL_NAME} {VERSION}")

    if cfg.auto_save:
        prompt_save_location(report, cfg.output_dir)

    return report

def module_check_url(do_vt: bool = True, do_us: bool = True,
                     label: str = "Check URL"):
    clear(); banner(compact=True)
    print_header(label)
    print()

    if not _check_requests():
        return

    url = _prompt("Enter URL to check")
    _do_full_check(url, do_vt=do_vt, do_us=do_us, label=label)

def module_batch_check():
    global _LAST_RESULTS
    clear(); banner(compact=True)
    print_header("Batch URL Scan")
    print()

    if not _check_requests():
        return

    fpath = _prompt("Path to file (one URL per line)")
    if not fpath or not os.path.isfile(fpath):
        err("File not found."); return

    with open(fpath, encoding="utf-8", errors="ignore") as f:
        urls = [ln.strip() for ln in f
                if ln.strip() and not ln.lstrip().startswith("#")]

    if not urls:
        err("No valid URLs found in file."); return

    nfo(f"Found {len(urls)} URL(s)")
    do_vt  = _prompt_bool("Include VirusTotal?",  True)
    do_us  = _prompt_bool("Include URLScan.io?",   True)
    delay  = _prompt_int("Delay between scans (seconds)", 2)
    print()

    cfg      = _CFG
    checker  = APIChecker(cfg)
    reports: List[Dict] = []

    for i, url in enumerate(urls, 1):
        print(progress_bar(i, len(urls), label=url[:45]))
        print()
        try:
            r = checker.full_check(url, do_vt=do_vt, do_us=do_us)
        except Exception as e:
            r = {
                "tool": TOOL_NAME, "version": VERSION,
                "url": url, "verdict": "ERROR",
                "virustotal": {"status":"ERROR","message":str(e)},
                "urlscan": None, "abuseipdb": None,
                "timestamp": now_str(),
            }
        reports.append(r)
        v  = r.get("verdict","?")
        vc = _VERDICT_COLOR.get(v, C.WHITE)
        ic = _VERDICT_ICON.get(v,"?")
        print("  " + color(f"{ic} {v}", vc) + color(f"  {url[:55]}", C.DIM))
        if i < len(urls):
            time.sleep(delay)

    _LAST_RESULTS = {"batch": reports}
    for r in reports:
        _SESSION_HISTORY.append(r)
        append_history(r, do_vt=do_vt, do_us=do_us)

    # Summary table
    print_header("Batch Summary")
    counts: Dict[str, int] = {}
    for r in reports:
        k = r.get("verdict","UNKNOWN")
        counts[k] = counts.get(k, 0) + 1
    for verdict, cnt in sorted(counts.items()):
        vc = _VERDICT_COLOR.get(verdict, C.WHITE)
        row(verdict, cnt, val_color=vc)

    print()
    prompt_save_location(reports[0] if reports else {}, cfg.output_dir,
                         reports_list=reports)

def module_ip_intel():
    clear(); banner(compact=True)
    print_header("IP / Domain Intelligence")
    print()

    if not _check_requests():
        return

    target = _prompt("Enter IP address or domain")
    if not target:
        err("No target provided."); return

    checker = APIChecker(_CFG)
    nfo(f"Querying AbuseIPDB for: {target}")
    result = run_with_spinner("AbuseIPDB lookup…",
                              checker.check_abuseipdb, target)

    section("AbuseIPDB Report")
    if result.get("status") == "SUCCESS":
        sc = result.get("abuseScore", 0)
        sc_c = C.RED + C.BOLD if sc >= 50 else C.ORANGE if sc >= 20 else C.GREEN
        row("IP",           result.get("ipAddress","—"))
        row("Abuse Score",  f"{sc}/100",    val_color=sc_c)
        row("ISP",          result.get("isp","—"))
        row("Country",      result.get("countryCode","—"))
        row("Usage Type",   result.get("usageType","—"))
        row("Total Reports",result.get("totalReports","—"))
        row("Last Reported",result.get("lastReported","—"), val_color=C.DIM)
    elif result.get("status") == "SKIPPED":
        warn("AbuseIPDB key not configured — use [8] Settings.")
    else:
        err(result.get("message","AbuseIPDB error."))

def module_last_results():
    global _LAST_RESULTS
    clear(); banner(compact=True)
    print_header("Last Scan Results")
    print()

    if _LAST_RESULTS is None:
        warn("No results yet — run a scan first."); return

    if "batch" in _LAST_RESULTS:
        reports = _LAST_RESULTS["batch"]
        nfo(f"Batch scan of {len(reports)} URL(s)")
        print()
        for r in reports:
            v  = r.get("verdict","?")
            vc = _VERDICT_COLOR.get(v, C.WHITE)
            ic = _VERDICT_ICON.get(v,"?")
            print("  " + color(f"{ic} {v:<12}", vc) +
                  color(r.get("url","?")[:55], C.WHITE))
        print()
        if _prompt_bool("Export batch results?"):
            prompt_save_location(
                reports[0] if reports else {},
                _CFG.output_dir,
                reports_list=reports
            )
    else:
        print_report(_LAST_RESULTS)
        print()
        if _prompt_bool("Export this result?"):
            prompt_save_location(_LAST_RESULTS, _CFG.output_dir)

def module_export():
    global _LAST_RESULTS
    clear(); banner(compact=True)
    print_header("Export Results")
    print()

    if _LAST_RESULTS is None:
        warn("No results to export — run a scan first."); return

    if "batch" in _LAST_RESULTS:
        rlist = _LAST_RESULTS["batch"]
        prompt_save_location(rlist[0] if rlist else {}, _CFG.output_dir,
                             reports_list=rlist)
    else:
        prompt_save_location(_LAST_RESULTS, _CFG.output_dir)

def module_settings():
    global _CFG
    clear(); banner(compact=True)
    print_header("Settings")
    print()
    cfg = _CFG

    section("API Keys")
    row("VirusTotal",  ("*" * 8 + cfg.vt_key[-4:]) if cfg.vt_key else color("NOT SET", C.RED))
    row("URLScan.io",  ("*" * 8 + cfg.us_key[-4:]) if cfg.us_key else color("NOT SET", C.RED))
    row("AbuseIPDB",   ("*" * 8 + cfg.ab_key[-4:]) if cfg.ab_key else color("NOT SET", C.GRAY))

    section("Scan Options")
    row("URLScan Visibility", cfg.visibility)
    row("Poll Interval",      f"{cfg.poll_interval}s")
    row("Max Poll Attempts",  cfg.poll_max)
    row("VT Threshold",       f"{cfg.vt_threshold} detections → MALICIOUS")
    row("Sus Threshold",      f"{cfg.sus_threshold} detections → SUSPICIOUS")

    section("Output")
    row("Output Directory",   cfg.output_dir)
    row("Auto-Save",          cfg.auto_save)
    row("Show Raw API Data",  cfg.show_raw)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("API Keys")
    vt_new = _prompt("VirusTotal API key (blank = keep)", "")
    if vt_new: cfg.vt_key = vt_new
    us_new = _prompt("URLScan API key   (blank = keep)", "")
    if us_new: cfg.us_key = us_new
    ab_new = _prompt("AbuseIPDB API key (blank = keep, optional)", "")
    if ab_new: cfg.ab_key = ab_new

    section("Scan Options")
    vis = _prompt("URLScan visibility [public/unlisted/private]", cfg.visibility)
    if vis in ("public","unlisted","private"):
        cfg.visibility = vis
    cfg.poll_interval = _prompt_int("Poll interval (seconds)", cfg.poll_interval)
    cfg.poll_max      = _prompt_int("Max poll attempts",       cfg.poll_max)
    cfg.vt_threshold  = _prompt_int("VT threshold (malicious)", cfg.vt_threshold)
    cfg.sus_threshold = _prompt_int("VT threshold (suspicious)", cfg.sus_threshold)

    section("Output")
    cfg.output_dir = _prompt("Output directory", cfg.output_dir)
    cfg.auto_save  = _prompt_bool("Prompt to save after each scan?", cfg.auto_save)
    cfg.show_raw   = _prompt_bool("Include raw API data in reports?", cfg.show_raw)

    cfg.save()
    print()
    ok("Settings saved to " + CONFIG_FILE)
    if not cfg.vt_key:
        warn("VirusTotal key not set — VT checks will be skipped.")
    if not cfg.us_key:
        warn("URLScan key not set — URLScan checks will be skipped.")
