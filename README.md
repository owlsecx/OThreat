<h1 align="center">🦉 OThreat</h1>

<p align="center"><b>Malicious URL Intelligence Engine</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OThreat is a malicious-URL intelligence engine that checks URL reputation against VirusTotal and URLScan.io. It submits and correlates results from both services to give a consolidated verdict, and supports batch analysis with CSV/JSON export. It is intended for authorized defensive analysis and never scans URLs without ownership or permission.

---

## ✨ Features

- URL reputation lookups via VirusTotal and URLScan.io, correlated into a single verdict
- Batch URL analysis from a list
- Threaded submission and polling for faster multi-URL runs
- Clear, colour-coded risk presentation in the terminal
- CSV and JSON export of results
- Offline --self-test for safe verification

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+** with `requests`

## 📥 Install

```bash
git clone https://github.com/owlsecx/OThreat.git
cd OThreat
pip install .          # installs the `OThreat` command
# or run it without installing:
python3 -m othreat
```

## 🚀 Usage

```bash
OThreat
OThreat --self-test
OThreat --help

# without installing:
python3 -m othreat --help
```

## 🗂️ Project layout

A Python package (`othreat/`): `api`, `banner`, `cli`, `config`, `deps`, `entry_point`, `export`, `history`, `interactive`, `menu`, `report`, `ui`, `ui_helpers`, `verdict`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
