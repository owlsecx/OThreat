

from __future__ import annotations
from .deps import Any, Dict, Optional, base64, datetime, time
from .config import OThreatConfig
from .ui import DEVELOPER, TOOL_NAME, VERSION, WEBSITE
from .ui_helpers import err, nfo, now_str, progress_bar, run_with_spinner
from .verdict import _compute_verdict

# ══════════════════════════════════════════════════════════════════════
#   API LAYER
# ══════════════════════════════════════════════════════════════════════

class APIChecker:
    VT_BASE    = "https://www.virustotal.com/api/v3/urls"
    US_SCAN    = "https://urlscan.io/api/v1/scan/"
    US_RESULT  = "https://urlscan.io/api/v1/result/"
    AB_CHECK   = "https://api.abuseipdb.com/api/v2/check"
    WHOIS_BASE = "https://rdap.org/domain/"

    def __init__(self, cfg: OThreatConfig):
        self.cfg = cfg
        try:
            import requests as _req
            self._req = _req
            self._ok  = True
        except ImportError:
            self._ok = False

    def _assert_requests(self) -> bool:
        if not self._ok:
            err("requests library not installed.")
            nfo("Install: pip install requests")
            return False
        return True

    # ── VirusTotal ───────────────────────────────────────────────────
    def check_virustotal(self, url: str) -> Dict:
        if not self.cfg.vt_key:
            return {"status": "ERROR",
                    "message": "VirusTotal API key not configured — use [8] Settings."}
        if not self._assert_requests():
            return {"status": "ERROR", "message": "requests not installed."}

        url_id   = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        endpoint = f"{self.VT_BASE}/{url_id}"
        headers  = {"x-apikey": self.cfg.vt_key, "Accept": "application/json"}

        try:
            resp = self._req.get(endpoint, headers=headers, timeout=20)
            if resp.status_code == 404:
                return {"status": "NOT_FOUND",
                        "message": "URL not in VirusTotal database."}
            if resp.status_code == 401:
                return {"status": "ERROR",
                        "message": "VirusTotal API key invalid or quota exceeded."}
            if resp.status_code == 429:
                return {"status": "ERROR",
                        "message": "VirusTotal rate limit reached — wait before retrying."}
            resp.raise_for_status()

            data  = resp.json()
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal   = stats.get("malicious",   0)
            sus   = stats.get("suspicious",  0)
            har   = stats.get("harmless",    0)
            und   = stats.get("undetected",  0)
            total = sum(stats.values()) if stats else 0
            last  = attrs.get("last_analysis_date")
            last_str = (datetime.utcfromtimestamp(last).strftime("%Y-%m-%d %H:%M UTC")
                        if last else "—")

            # Top malicious engines (up to 5)
            engines_raw = attrs.get("last_analysis_results", {})
            mal_engines = [k for k, v in engines_raw.items()
                           if isinstance(v, dict) and v.get("category") == "malicious"][:5]

            return {
                "status":          "SUCCESS",
                "malicious":       mal,
                "suspicious":      sus,
                "harmless":        har,
                "undetected":      und,
                "total_engines":   total,
                "detection_rate":  f"{mal}/{total}",
                "last_analysis":   last_str,
                "categories":      attrs.get("categories", {}),
                "tags":            attrs.get("tags", []),
                "reputation":      attrs.get("reputation", 0),
                "mal_engines":     mal_engines,
                "vt_link":         f"https://www.virustotal.com/gui/url/{url_id}/details",
                "raw":             data if self.cfg.show_raw else {},
            }

        except Exception as e:
            return {"status": "ERROR", "message": f"VT request failed: {e}"}

    # ── URLScan Submit ───────────────────────────────────────────────
    def submit_urlscan(self, url: str) -> Optional[str]:
        if not self.cfg.us_key:
            return None
        if not self._assert_requests():
            return None

        headers = {"API-Key": self.cfg.us_key, "Content-Type": "application/json"}
        payload = {"url": url, "visibility": self.cfg.visibility}

        try:
            resp = self._req.post(self.US_SCAN, headers=headers,
                                  json=payload, timeout=20)
            if resp.status_code == 401:
                err("URLScan API key invalid."); return None
            if resp.status_code == 400:
                err(f"URLScan rejected URL: {resp.json().get('message', '')}"); return None
            if resp.status_code == 429:
                err("URLScan rate limit — slow down."); return None
            resp.raise_for_status()
            return resp.json().get("uuid")
        except Exception as e:
            err(f"URLScan submit failed: {e}"); return None

    # ── URLScan Poll ─────────────────────────────────────────────────
    def get_urlscan_report(self, uuid: str) -> Dict:
        if not uuid:
            return {"status": "ERROR", "message": "No UUID."}
        if not self._assert_requests():
            return {"status": "ERROR", "message": "requests not installed."}
        try:
            resp = self._req.get(f"{self.US_RESULT}{uuid}/", timeout=20)
            if resp.status_code == 404:
                return {"status": "PENDING", "message": "Scan still running."}
            resp.raise_for_status()
            data     = resp.json()
            verdicts = data.get("verdicts", {})
            task     = data.get("task", {})
            page     = data.get("page", {})
            stats    = data.get("stats", {})
            return {
                "status":       "COMPLETED",
                "malicious":    data.get("data", {}).get("malicious", False),
                "score":        verdicts.get("urlscan", {}).get("score", 0),
                "verdict":      verdicts.get("urlscan", {}).get("verdict", "N/A"),
                "community":    verdicts.get("community", {}).get("verdict", "N/A"),
                "description":  verdicts.get("urlscan", {}).get("description", "N/A"),
                "screenshot":   task.get("screenshotURL", "N/A"),
                "report_url":   task.get("reportURL", "N/A"),
                "country":      task.get("country", "N/A"),
                "server":       page.get("server", "N/A"),
                "ip":           page.get("ip", "N/A"),
                "asn":          page.get("asn", "N/A"),
                "asnname":      page.get("asnname", "N/A"),
                "tlsIssuer":    page.get("tlsIssuer", "N/A"),
                "domain":       page.get("domain", "N/A"),
                "requests":     stats.get("requests", 0),
                "uuid":         uuid,
                "raw":          data if self.cfg.show_raw else {},
            }
        except Exception as e:
            return {"status": "ERROR", "message": f"URLScan poll failed: {e}"}

    # ── AbuseIPDB ────────────────────────────────────────────────────
    def check_abuseipdb(self, ip_or_domain: str) -> Dict:
        if not self.cfg.ab_key:
            return {"status": "SKIPPED", "message": "AbuseIPDB key not configured."}
        if not self._assert_requests():
            return {"status": "ERROR", "message": "requests not installed."}
        headers = {"Key": self.cfg.ab_key, "Accept": "application/json"}
        params  = {"ipAddress": ip_or_domain, "maxAgeInDays": 90}
        try:
            resp = self._req.get(self.AB_CHECK, headers=headers,
                                 params=params, timeout=15)
            if resp.status_code in (401, 403):
                return {"status": "ERROR", "message": "AbuseIPDB key invalid."}
            resp.raise_for_status()
            d    = resp.json().get("data", {})
            return {
                "status":        "SUCCESS",
                "ipAddress":     d.get("ipAddress", ip_or_domain),
                "abuseScore":    d.get("abuseConfidenceScore", 0),
                "isPublic":      d.get("isPublic", True),
                "countryCode":   d.get("countryCode", "N/A"),
                "isp":           d.get("isp", "N/A"),
                "domain":        d.get("domain", "N/A"),
                "totalReports":  d.get("totalReports", 0),
                "lastReported":  d.get("lastReportedAt", "N/A"),
                "usageType":     d.get("usageType", "N/A"),
            }
        except Exception as e:
            return {"status": "ERROR", "message": f"AbuseIPDB failed: {e}"}

    # ── Full Combined Check ──────────────────────────────────────────
    def full_check(self, url: str, do_vt: bool = True, do_us: bool = True) -> Dict:
        report: Dict[str, Any] = {
            "tool":       TOOL_NAME,
            "version":    VERSION,
            "developer":  DEVELOPER,
            "website":    WEBSITE,
            "timestamp":  now_str(),
            "url":        url,
            "virustotal": None,
            "urlscan":    None,
            "abuseipdb":  None,
            "verdict":    "UNKNOWN",
        }

        # ── VirusTotal ────────────────────────────────────────────────
        if do_vt and self.cfg.vt_key:
            nfo("Querying VirusTotal…")
            report["virustotal"] = run_with_spinner(
                "VirusTotal lookup…", self.check_virustotal, url)
        else:
            report["virustotal"] = {
                "status": "SKIPPED",
                "message": "VT check disabled or key missing."
            }

        # ── URLScan ───────────────────────────────────────────────────
        if do_us and self.cfg.us_key:
            nfo("Submitting to URLScan.io…")
            uuid = run_with_spinner("Submitting to URLScan…",
                                    self.submit_urlscan, url)
            if uuid:
                nfo(f"Submitted — UUID: {uuid}")
                us_result: Dict = {"status": "PENDING"}
                for attempt in range(1, self.cfg.poll_max + 1):
                    print(progress_bar(attempt, self.cfg.poll_max,
                                       label=f"Poll [{attempt}/{self.cfg.poll_max}]"))
                    time.sleep(self.cfg.poll_interval)
                    us_result = self.get_urlscan_report(uuid)
                    if us_result.get("status") != "PENDING":
                        print()
                        break
                report["urlscan"] = us_result
            else:
                report["urlscan"] = {"status": "ERROR",
                                     "message": "URLScan submission failed."}
        else:
            report["urlscan"] = {
                "status": "SKIPPED" if not do_us else "ERROR",
                "message": "" if not do_us else "URLScan API key not configured."
            }

        report["verdict"] = _compute_verdict(report, self.cfg)
        return report
