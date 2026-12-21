

from __future__ import annotations
from .deps import Dict, List, Optional, csv, json, os
from .ui import C, TOOL_NAME, VERSION, WEBSITE, color
from .ui_helpers import _prompt, err, ok, print_header, ts_compact
from .verdict import _VERDICT_ICON

# ══════════════════════════════════════════════════════════════════════
#   SAVE / EXPORT
# ══════════════════════════════════════════════════════════════════════

def _ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path

def save_as_json(report: Dict, out_dir: str) -> str:
    _ensure_dir(out_dir)
    ts   = ts_compact()
    path = os.path.join(out_dir, f"othreat_{ts}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return path

def save_as_csv(reports: List[Dict], out_dir: str, prefix: str = "othreat") -> str:
    _ensure_dir(out_dir)
    ts   = ts_compact()
    path = os.path.join(out_dir, f"{prefix}_{ts}.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["URL", "Verdict", "VT Malicious", "VT Suspicious",
                    "VT Total", "VT Detection Rate",
                    "URLScan Score", "URLScan Malicious",
                    "URLScan Country", "URLScan IP",
                    "AbuseIPDB Score", "Timestamp"])
        rows = reports if isinstance(reports, list) else [reports]
        for r in rows:
            vt = r.get("virustotal") or {}
            us = r.get("urlscan")    or {}
            ab = r.get("abuseipdb") or {}
            w.writerow([
                r.get("url",""),
                r.get("verdict",""),
                vt.get("malicious",""),
                vt.get("suspicious",""),
                vt.get("total_engines",""),
                vt.get("detection_rate",""),
                us.get("score",""),
                us.get("malicious",""),
                us.get("country",""),
                us.get("ip",""),
                ab.get("abuseScore",""),
                r.get("timestamp",""),
            ])
    return path

def save_as_txt(report: Dict, out_dir: str) -> str:
    _ensure_dir(out_dir)
    ts    = ts_compact()
    path  = os.path.join(out_dir, f"othreat_{ts}.txt")
    lines = []
    lines.append(f"OThreat {VERSION} — Threat Intelligence Report")
    lines.append(f"Generated : {report.get('timestamp','')}")
    lines.append(f"URL       : {report.get('url','')}")
    lines.append(f"Verdict   : {report.get('verdict','')}")
    lines.append("")
    vt = report.get("virustotal") or {}
    if vt.get("status") == "SUCCESS":
        lines.append("[VirusTotal]")
        lines.append(f"  Detection   : {vt.get('detection_rate','')}")
        lines.append(f"  Suspicious  : {vt.get('suspicious','')}")
        lines.append(f"  Last Scan   : {vt.get('last_analysis','')}")
        lines.append(f"  Link        : {vt.get('vt_link','')}")
        lines.append("")
    us = report.get("urlscan") or {}
    if us.get("status") == "COMPLETED":
        lines.append("[URLScan.io]")
        lines.append(f"  Score       : {us.get('score','')}")
        lines.append(f"  Malicious   : {us.get('malicious','')}")
        lines.append(f"  IP          : {us.get('ip','')}")
        lines.append(f"  Country     : {us.get('country','')}")
        lines.append(f"  Report URL  : {us.get('report_url','')}")
        lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path

def save_as_html(report: Dict, out_dir: str) -> str:
    _ensure_dir(out_dir)
    ts   = ts_compact()
    path = os.path.join(out_dir, f"othreat_{ts}.html")
    v    = report.get("verdict","UNKNOWN")
    v_color = {"MALICIOUS":"#ff4444","SUSPICIOUS":"#ff8800",
                "CLEAN":"#44cc44","UNKNOWN":"#888888","ERROR":"#666666"}.get(v,"#888")
    vt   = report.get("virustotal") or {}
    us   = report.get("urlscan")    or {}
    ab   = report.get("abuseipdb") or {}

    def _tbl_row(k, v_):
        return f"<tr><td>{k}</td><td>{v_}</td></tr>"

    vt_rows = ""
    if vt.get("status") == "SUCCESS":
        vt_rows = "".join([
            _tbl_row("Detection", vt.get("detection_rate","")),
            _tbl_row("Suspicious", vt.get("suspicious","")),
            _tbl_row("Last Analysis", vt.get("last_analysis","")),
            _tbl_row("VT Link", f"<a href='{vt.get('vt_link','')}' target='_blank'>View</a>"),
        ])
    us_rows = ""
    if us.get("status") == "COMPLETED":
        us_rows = "".join([
            _tbl_row("Score",     us.get("score","")),
            _tbl_row("Malicious", str(us.get("malicious",""))),
            _tbl_row("IP",        us.get("ip","")),
            _tbl_row("Country",   us.get("country","")),
            _tbl_row("Report",    f"<a href='{us.get('report_url','')}' target='_blank'>View</a>"),
        ])
    ab_rows = ""
    if ab.get("status") == "SUCCESS":
        ab_rows = "".join([
            _tbl_row("IP",           ab.get("ipAddress","")),
            _tbl_row("Abuse Score",  ab.get("abuseScore","")),
            _tbl_row("ISP",          ab.get("isp","")),
            _tbl_row("Country",      ab.get("countryCode","")),
        ])

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>OThreat Report — {report.get('url','')[:60]}</title>
<style>
 *{{box-sizing:border-box;margin:0;padding:0}}
 body{{background:#0d1117;color:#e6edf3;font-family:'Segoe UI',monospace;padding:2rem}}
 h1{{color:#58a6ff;margin-bottom:.5rem}}
 h2{{color:#8b949e;font-size:.85rem;margin-bottom:2rem}}
 .verdict{{display:inline-block;padding:.4rem 1.2rem;border-radius:4px;
           font-size:1.4rem;font-weight:bold;color:#fff;
           background:{v_color};margin-bottom:1.5rem}}
 .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;
        padding:1.2rem;margin-bottom:1rem}}
 .card h3{{color:#58a6ff;margin-bottom:.8rem;font-size:.95rem;text-transform:uppercase}}
 table{{width:100%;border-collapse:collapse}}
 td{{padding:.35rem .6rem;border-bottom:1px solid #21262d;font-size:.88rem}}
 td:first-child{{color:#8b949e;width:40%}}
 a{{color:#58a6ff}}
 .ts{{color:#484f58;font-size:.8rem}}
</style>
</head>
<body>
<h1>🦉 OThreat — Threat Intelligence Report</h1>
<h2>{report.get('url','')}</h2>
<div class="verdict">{_VERDICT_ICON.get(v,'?')}  {v}</div>
<p class="ts">Scanned: {report.get('timestamp','')}  ·  {TOOL_NAME} {VERSION}  ·  {WEBSITE}</p>
<br/>
{"<div class='card'><h3>VirusTotal</h3><table>" + vt_rows + "</table></div>" if vt_rows else ""}
{"<div class='card'><h3>URLScan.io</h3><table>" + us_rows + "</table></div>" if us_rows else ""}
{"<div class='card'><h3>AbuseIPDB</h3><table>" + ab_rows + "</table></div>" if ab_rows else ""}
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path

def prompt_save_location(report: Dict, default_dir: str,
                         reports_list: Optional[List[Dict]] = None) -> None:
    """Interactive: let user pick format(s) and destination directory."""
    print_header("Export Results")
    print()
    print(color("  Choose output format(s):", C.WHITE))
    print()
    print("  " + color("[1]", C.GREEN)   + "  JSON       — full structured report")
    print("  " + color("[2]", C.CYAN)    + "  CSV        — flat table (Excel-friendly)")
    print("  " + color("[3]", C.YELLOW)  + "  TXT        — plain-text summary")
    print("  " + color("[4]", C.MAGENTA) + "  HTML       — styled browser report")
    print("  " + color("[5]", C.TEAL)    + "  ALL        — save all four formats")
    print("  " + color("[0]", C.RED)     + "  Cancel")
    print()
    try:
        fmt_choice = input(color("  [»] Format: ", C.YELLOW)).strip()
    except EOFError:
        print()
        fmt_choice = "0"

    if fmt_choice == "0":
        return

    out_dir = _prompt("Output directory", default_dir)

    saved: List[str] = []
    rlist = reports_list or [report]

    if fmt_choice in ("1", "5"):
        for r in rlist:
            p = save_as_json(r, out_dir)
            saved.append(p)
    if fmt_choice in ("2", "5"):
        p = save_as_csv(rlist, out_dir)
        saved.append(p)
    if fmt_choice in ("3", "5"):
        for r in rlist:
            p = save_as_txt(r, out_dir)
            saved.append(p)
    if fmt_choice in ("4", "5"):
        for r in rlist:
            p = save_as_html(r, out_dir)
            saved.append(p)
    if not saved:
        err("Invalid format choice — nothing saved."); return

    print()
    for p in saved:
        ok(f"Saved: {p}")
