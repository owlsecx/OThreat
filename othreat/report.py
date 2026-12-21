

from __future__ import annotations
from .deps import Dict
from .config import _CFG
from .ui import C, color
from .ui_helpers import err, nfo, print_header, row, section, warn
from .verdict import _VERDICT_COLOR, _VERDICT_ICON

# ══════════════════════════════════════════════════════════════════════
#   REPORT DISPLAY
# ══════════════════════════════════════════════════════════════════════

def print_report(report: Dict):
    v    = report.get("verdict", "UNKNOWN")
    vc   = _VERDICT_COLOR.get(v, C.WHITE)
    icon = _VERDICT_ICON.get(v, "?")

    print_header(f"Scan Report — {report.get('url','?')[:55]}", width=68)

    # Verdict banner
    print()
    verdict_line = f"  {icon}  {v}"
    pad = 68 - len(verdict_line) - 2
    print("  " + color("╔" + "═" * 64 + "╗", vc))
    print("  " + color("║", vc) +
          color(f"  {icon}  {v}", C.BOLD + vc) +
          " " * max(pad - 2, 0) +
          color(f"  {report.get('timestamp','')}", C.DIM) +
          color("  ║", vc))
    print("  " + color("╚" + "═" * 64 + "╝", vc))

    # URL details
    section("Target")
    row("URL", report.get("url","?")[:65])
    row("Scanned", report.get("timestamp","—"), val_color=C.DIM)

    # ── VirusTotal ────────────────────────────────────────────────────
    vt = report.get("virustotal") or {}
    section("VirusTotal")
    st = vt.get("status", "—")
    if st == "SUCCESS":
        mal  = vt.get("malicious", 0)
        sus  = vt.get("suspicious", 0)
        tot  = vt.get("total_engines", 0)
        mal_c = C.RED + C.BOLD if mal >= _CFG.vt_threshold else C.ORANGE if mal >= 1 else C.GREEN
        row("Detection",    color(f"{mal}/{tot} engines", mal_c))
        row("Suspicious",   sus, val_color=C.ORANGE if sus > 0 else C.GREEN)
        row("Harmless",     vt.get("harmless", 0),    val_color=C.GREEN)
        row("Undetected",   vt.get("undetected", 0),  val_color=C.DIM)
        row("Reputation",   vt.get("reputation", 0),
            val_color=C.RED if vt.get("reputation",0) < -5 else C.GREEN)
        row("Last Analysis",vt.get("last_analysis","—"), val_color=C.DIM)
        cats = vt.get("categories", {})
        if cats:
            row("Categories", ", ".join(set(cats.values()))[:60], val_color=C.DIM)
        tags = vt.get("tags", [])
        if tags:
            row("Tags",       ", ".join(tags[:8]), val_color=C.DIM)
        engines = vt.get("mal_engines", [])
        if engines:
            row("Flagged By",  ", ".join(engines), val_color=C.RED)
        row("VT Link",      vt.get("vt_link","—"), val_color=C.BLUE)
    elif st == "NOT_FOUND":
        warn("URL not in VirusTotal database (never been scanned).")
    elif st == "SKIPPED":
        nfo("VirusTotal check skipped.")
    else:
        err(vt.get("message", "VirusTotal error."))

    # ── URLScan ───────────────────────────────────────────────────────
    us = report.get("urlscan") or {}
    section("URLScan.io")
    us_st = us.get("status","—")
    if us_st == "COMPLETED":
        mal_us = us.get("malicious", False)
        score  = us.get("score", 0)
        score_c = C.RED if isinstance(score, (int,float)) and score >= 50 else C.GREEN
        row("Malicious",   color("YES ☠", C.RED + C.BOLD) if mal_us else color("NO ✔", C.GREEN))
        row("Score",       score, val_color=score_c)
        row("Verdict",     us.get("verdict","—"))
        row("Community",   us.get("community","—"))
        row("Server",      us.get("server","—"))
        row("IP",          us.get("ip","—"),       val_color=C.TEAL)
        row("ASN",         us.get("asn","—") + "  " + us.get("asnname",""), val_color=C.DIM)
        row("TLS Issuer",  us.get("tlsIssuer","—"), val_color=C.DIM)
        row("Country",     us.get("country","—"))
        row("Requests",    us.get("requests",0))
        row("Description", str(us.get("description","—"))[:60], val_color=C.DIM)
        row("Report",      us.get("report_url","—"),  val_color=C.BLUE)
        row("Screenshot",  us.get("screenshot","—"),  val_color=C.BLUE)
    elif us_st == "PENDING":
        warn("URLScan scan is still running — try again later or increase poll_max.")
    elif us_st == "SKIPPED":
        nfo("URLScan check skipped.")
    else:
        err(us.get("message", "URLScan error."))

    # ── AbuseIPDB ─────────────────────────────────────────────────────
    ab = report.get("abuseipdb")
    if ab and ab.get("status") == "SUCCESS":
        section("AbuseIPDB")
        sc = ab.get("abuseScore", 0)
        row("IP",           ab.get("ipAddress","—"))
        row("Abuse Score",  f"{sc}/100",
            val_color=C.RED + C.BOLD if sc >= 50 else C.ORANGE if sc >= 20 else C.GREEN)
        row("ISP",          ab.get("isp","—"))
        row("Country",      ab.get("countryCode","—"))
        row("Usage Type",   ab.get("usageType","—"), val_color=C.DIM)
        row("Total Reports",ab.get("totalReports",0))
        row("Last Reported",ab.get("lastReported","—"), val_color=C.DIM)

    print()
