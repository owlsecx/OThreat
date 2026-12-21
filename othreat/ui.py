

from __future__ import annotations
from .deps import Any, os, re

# ══════════════════════════════════════════════════════════════════════
#   TERMINAL COLORS
# ══════════════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;135m"
    TEAL    = "\033[38;5;45m"
    GRAY    = "\033[38;5;240m"
    LGREEN  = "\033[38;5;119m"

def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET

def strip_ansi(text: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', text)

# ══════════════════════════════════════════════════════════════════════
#   CONSTANTS
# ══════════════════════════════════════════════════════════════════════

VERSION      = "v1.0"
TOOL_NAME    = "OThreat"
DEVELOPER    = "khaled.s.haddad"
WEBSITE      = "owlsec.org"
CONFIG_FILE  = os.path.expanduser("~/.othreat_config.json")
HISTORY_FILE = os.path.expanduser("~/.othreat_history.json")

BANNER_ART = r"""
  ██████╗ ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗
 ██╔═══██╗╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝
 ██║   ██║   ██║   ███████║██████╔╝█████╗  ███████║   ██║   
 ██║   ██║   ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║   
 ╚██████╔╝   ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║   
  ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝  
"""
