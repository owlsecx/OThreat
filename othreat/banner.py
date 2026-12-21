

from __future__ import annotations
from .ui import BANNER_ART, C, DEVELOPER, TOOL_NAME, VERSION, WEBSITE, color, strip_ansi

# ══════════════════════════════════════════════════════════════════════
#   BANNER & HELP
# ══════════════════════════════════════════════════════════════════════

def banner(compact: bool = False):
    if not compact:
        print(color(BANNER_ART, C.CYAN))
        print(color(f"      Malicious URL Intelligence Engine  {VERSION}", C.MAGENTA + C.BOLD))
        print(color("      VirusTotal  ·  URLScan.io  ·  AbuseIPDB  ·  Threat Scoring", C.WHITE))
        print()
        print(color("  Developer : ", C.DIM) + color(DEVELOPER, C.CYAN) +
              color("   |   Website : ", C.DIM) + color(WEBSITE, C.CYAN) +
              color(f"   |   {VERSION}", C.GRAY))
        print(color("─" * 68, C.CYAN))
        print()
    else:
        print(color(f"  {TOOL_NAME} {VERSION}", C.CYAN + C.BOLD) +
              color(f"  |  {WEBSITE}", C.DIM))
        print(color("─" * 68, C.CYAN))

def show_help():
    W = 66

    def box_line(content: str = "", fill: str = " "):
        raw  = strip_ansi(content)
        pad  = W - len(raw)
        return color("║", C.CYAN) + content + fill * max(pad, 0) + color("║", C.CYAN)

    def sep(char: str = "═"):
        return color("╠" + char * W + "╣", C.CYAN)

    def top():
        return color("╔" + "═" * W + "╗", C.CYAN)

    def bot():
        return color("╚" + "═" * W + "╝", C.CYAN)

    def title(t: str):
        pad = W - len(t)
        return color("║", C.CYAN) + color(t, C.BOLD + C.WHITE) + " " * max(pad, 0) + color("║", C.CYAN)

    def section_hdr(t: str):
        line = "  ┌─[ " + t + " ]"
        raw  = strip_ansi(line)
        pad  = W - len(raw)
        return color("║", C.CYAN) + color("  ┌─[ ", C.YELLOW) + color(t, C.YELLOW + C.BOLD) + color(" ]", C.YELLOW) + " " * max(pad, 0) + color("║", C.CYAN)

    def item(prefix: str, text: str, prefix_color: str = C.WHITE, text_color: str = C.DIM + C.WHITE):
        line = "  │  " + prefix + "  " + text
        raw  = strip_ansi(line)
        pad  = W - len(raw)
        return (color("║", C.CYAN) + "  " + color("│", C.YELLOW) +
                "  " + color(prefix, prefix_color) +
                "  " + color(text, text_color) +
                " " * max(pad, 0) + color("║", C.CYAN))

    def blank():
        return color("║", C.CYAN) + " " * W + color("║", C.CYAN)

    print()
    print(top())
    print(title("       OThreat — Help & Usage Guide                   "))
    print(title(f"       {TOOL_NAME} {VERSION}  ·  {WEBSITE}                              "))
    print(sep())

    # ── DESCRIPTION ──────────────────────────────────────────────────
    print(section_hdr("DESCRIPTION"))
    for line in [
        "Checks URL reputation across multiple threat intelligence",
        "platforms: VirusTotal, URLScan.io, and optional AbuseIPDB.",
        "Supports single URL, batch file, and interactive history.",
    ]:
        print(item("", line, text_color=C.WHITE))
    print(blank())

    # ── MODES ─────────────────────────────────────────────────────────
    print(section_hdr("SCAN MODES"))
    modes = [
        ("[1]", "Full Check      ", "VirusTotal + URLScan.io combined scan",    C.GREEN),
        ("[2]", "Batch Scan      ", "Check multiple URLs from a text file",     C.CYAN),
        ("[3]", "VT Only         ", "VirusTotal lookup only (fast, no wait)",   C.YELLOW),
        ("[4]", "URLScan Only    ", "Submit + poll URLScan.io scan engine",     C.MAGENTA),
        ("[5]", "IP/Domain Intel ", "Whois + AbuseIPDB reputation check",       C.TEAL),
        ("[6]", "History         ", "Browse & re-view previous scan results",   C.BLUE),
        ("[7]", "Export Results  ", "Save last results (JSON/CSV/TXT/HTML)",    C.ORANGE),
        ("[8]", "Settings        ", "API keys, output format, polling config",  C.PURPLE),
    ]
    for num, name, desc, clr in modes:
        line = name + "─ " + desc
        raw  = "  │  " + num + "  " + line
        pad  = W - len(raw)
        print(color("║", C.CYAN) + "  " + color("│", C.YELLOW) + "  " +
              color(num, clr + C.BOLD) + "  " +
              color(name, C.WHITE) + color("─ " + desc, C.DIM) +
              " " * max(pad, 0) + color("║", C.CYAN))
    print(blank())

    # ── API KEYS ──────────────────────────────────────────────────────
    print(section_hdr("API KEYS REQUIRED"))
    apis = [
        ("VirusTotal ", "https://www.virustotal.com/gui/my-apikey"),
        ("URLScan.io ", "https://urlscan.io/user/profile/"),
        ("AbuseIPDB  ", "https://www.abuseipdb.com/api   (optional)"),
    ]
    for name, url in apis:
        print(item(color("►", C.CYAN), color(name, C.CYAN + C.BOLD) + " " + color(url, C.BLUE)))
    print(item("", color("→ Configure via ", C.DIM) + color("[8] Settings", C.YELLOW) + color(" before scanning.", C.DIM)))
    print(blank())

    # ── VERDICTS ──────────────────────────────────────────────────────
    print(section_hdr("THREAT VERDICTS"))
    verdicts = [
        (color("● MALICIOUS ", C.RED + C.BOLD),   "VT detections ≥ 5  OR  URLScan flagged malicious"),
        (color("● SUSPICIOUS", C.ORANGE),          "VT detections 1–4  OR  URLScan score elevated"),
        (color("● CLEAN     ", C.GREEN),           "0 detections, all engines agree — safe"),
        (color("● UNKNOWN   ", C.DIM + C.WHITE),   "URL not in VT database (never scanned)"),
        (color("● ERROR     ", C.GRAY),            "API key missing or network failure"),
    ]
    for badge, desc in verdicts:
        line = "  │  " + strip_ansi(badge) + "  " + desc
        pad  = W - len(line)
        print(color("║", C.CYAN) + "  " + color("│", C.YELLOW) +
              "  " + badge + "  " + color(desc, C.DIM) +
              " " * max(pad, 0) + color("║", C.CYAN))
    print(blank())

    # ── OUTPUT FORMATS ────────────────────────────────────────────────
    print(section_hdr("OUTPUT FORMATS"))
    fmts = [
        ("JSON ", "Full structured report with all raw API fields"),
        ("CSV  ", "Flat summary table — ideal for spreadsheets"),
        ("TXT  ", "Plain-text human-readable report"),
        ("HTML ", "Styled browser-viewable report with colour coding"),
    ]
    for fmt, desc in fmts:
        print(item(color(fmt, C.LGREEN + C.BOLD), desc))
    print(item("", color("→ Choose format interactively via ", C.DIM) + color("[7] Export Results", C.YELLOW)))
    print(blank())

    # ── CLI FLAGS ─────────────────────────────────────────────────────
    print(section_hdr("COMMAND-LINE FLAGS"))
    flags = [
        ("--help  / -h ", "Show this help screen and exit"),
        ("--url <URL>  ", "Check a single URL directly (non-interactive)"),
        ("--batch <file>", "Batch scan from file, output to stdout"),
        ("--vt-only    ", "Skip URLScan, VirusTotal only"),
        ("--us-only    ", "Skip VirusTotal, URLScan only"),
        ("--out <dir>  ", "Override output directory for this run"),
        ("--format <fmt>", "Output format: json | csv | txt | html"),
        ("--config <file>", "Use alternate config file path"),
        ("--no-color   ", "Disable ANSI color output"),
        ("--version    ", "Print version string and exit"),
    ]
    for flag, desc in flags:
        print(item(color(flag, C.TEAL), desc))
    print(blank())

    # ── EXAMPLES ──────────────────────────────────────────────────────
    print(section_hdr("EXAMPLES"))
    examples = [
        "OThreat --url https://example.com",
        "OThreat --batch urls.txt --format csv",
        "OThreat --url https://evil.site --vt-only",
        "OThreat --url https://test.org --out /tmp/reports",
    ]
    for ex in examples:
        raw = "  │  $ " + ex
        pad = W - len(raw)
        print(color("║", C.CYAN) + "  " + color("│", C.YELLOW) +
              "  " + color("$ ", C.GREEN) + color(ex, C.LGREEN) +
              " " * max(pad, 0) + color("║", C.CYAN))
    print(blank())

    print(bot())
    print()
