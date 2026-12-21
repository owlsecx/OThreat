

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ╔══════════════════════════════════════════════════════════════════════╗
# ║                                                                      ║
# ║   ██████╗ ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗       ║
# ║  ██╔═══██╗╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝       ║
# ║  ██║   ██║   ██║   ███████║██████╔╝█████╗  ███████║   ██║          ║
# ║  ██║   ██║   ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║          ║
# ║  ╚██████╔╝   ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║          ║
# ║   ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝          ║
# ║                                                                      ║
# ║   Tool       : OThreat — Malicious URL Intelligence Engine           ║
# ║   Category   : ODefense / Threat Intelligence                        ║
# ║   Purpose    : URL reputation via VirusTotal + URLScan.io            ║
# ║   Developer  : khaled.s.haddad                                       ║
# ║   Website    : owlsec.org                                            ║
# ║   Version    : v1.0                                                  ║
# ║   Year       : 2026                                                  ║
# ║                                                                      ║
# ║   LEGAL NOTICE:                                                      ║
# ║   For EDUCATIONAL and AUTHORIZED security analysis ONLY.             ║
# ║   Never scan URLs without ownership or explicit written permission.  ║
# ║                                                                      ║
# ╚══════════════════════════════════════════════════════════════════════╝

from __future__ import annotations
import argparse

import base64
import csv
import json
import os
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
