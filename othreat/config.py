

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, json, os
from .ui import CONFIG_FILE
from .ui_helpers import warn

# ══════════════════════════════════════════════════════════════════════
#   CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

class OThreatConfig:
    """Persistent configuration stored at ~/.othreat_config.json"""

    DEFAULTS: Dict[str, Any] = {
        "vt_key":          "",
        "us_key":          "",
        "ab_key":          "",         # AbuseIPDB
        "poll_interval":   10,
        "poll_max":        8,
        "output_dir":      str(Path.home() / "OThreat_Results"),
        "save_json":       True,
        "save_csv":        False,
        "save_txt":        False,
        "save_html":       False,
        "visibility":      "public",   # URLScan: public / unlisted / private
        "vt_threshold":    5,          # detections to call MALICIOUS
        "sus_threshold":   1,          # detections to call SUSPICIOUS
        "no_color":        False,
        "auto_save":       True,       # auto-save after every scan
        "show_raw":        False,      # show raw API response in report
    }

    def __init__(self):
        self._data: Dict[str, Any] = dict(self.DEFAULTS)
        self.load()

    def __getattr__(self, key: str):
        if key.startswith("_"):
            raise AttributeError(key)
        return self._data.get(key, self.DEFAULTS.get(key))

    def __setattr__(self, key: str, val: Any):
        if key.startswith("_"):
            super().__setattr__(key, val)
        else:
            self._data[key] = val

    def load(self):
        if os.path.isfile(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, encoding="utf-8") as f:
                    saved = json.load(f)
                self._data.update(saved)
            except Exception:
                pass

    def save(self):
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2)
        except Exception as e:
            warn(f"Could not save config: {e}")

    def as_dict(self) -> Dict:
        return dict(self._data)


_CFG: OThreatConfig            = OThreatConfig()
_LAST_RESULTS: Optional[Dict]  = None
_SESSION_HISTORY: List[Dict]   = []
