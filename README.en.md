# WebVulnScanner

<p align="center">
  <strong>A full-featured web vulnerability scanner: detection, verification, attack-chain assembly and report delivery</strong>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-v14.8.0-blue">
  <img alt="Python" src="https://img.shields.io/badge/python-%3E%3D3.10-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Modules" src="https://img.shields.io/badge/modules-90-orange">
  <img alt="PoC Templates" src="https://img.shields.io/badge/PoC%20templates-11907-red">
</p>

> **For authorized penetration testing and security research only.** Do not scan or test any system without the owner's written authorization.

[中文说明](README.md)

WebVulnScanner combines asset and fingerprint discovery, vulnerability detection, automated PoC verification, service-level checks, attack-chain assembly and report generation in one tool. Findings carry reproducible requests, responses and evidence wherever possible, so results can be reviewed, fixed and delivered.

Current version: **v14.8.0**
Author: 火柴 ([huocai250](https://github.com/huocai250))

---

## Features

| Capability | Description |
|---|---|
| **90 scan modules** | Information gathering, fingerprinting, WAF detection, transport/config security, information disclosure, injection, XSS, file/path issues, API security, authn/authz and common service risks; 36 modules are passive |
| **8,595 PoC templates** | 29 built-in templates plus 8,566 nuclei-compatible templates, filterable by ID, tag and severity |
| **Evidence-backed findings** | Raw request/response, evidence, confidence and remediation advice attached by default |
| **Attack chains** | 11 chain rules link related findings into full paths, with automatic pivoting to service checks |
| **False-positive control** | Soft-404 calibration, baseline signatures, weak-matcher guards, anonymous control requests, cross-module dedup |
| **Multiple modes** | CLI, Tkinter GUI, Flask Web UI with task queue, batch scanning, passive mode, detection-only mode |
| **Authenticated testing** | Cookies, custom headers, form-login session keeping, dual-account authorization comparison, Burp raw-request import |
| **Result management** | SQLite store, resume-after-interruption, incremental scanning, scan diff (new / fixed / persistent) |
| **Assets & efficiency** | Asset discovery (subdomains, certificate transparency, concurrent port probing), proxy pool, request replay, dictionary management, false-positive marking |
| **Delivery & integration** | Bilingual reports, one-click delivery bundle (report + evidence), Burp import/export, continuous monitoring, webhooks (DingTalk / Feishu / generic) |
| **Report formats** | JSON, HTML, Markdown, CSV, PDF, SARIF 2.1.0, customizable title/organization |
| **Extensible** | YAML signature templates, custom YAML rules, custom PoCs, Python plugins and a plugin marketplace |

## Installation

Requirements: Python **3.10+**, Windows / Linux / macOS. Base dependencies: `requests`, `urllib3`, `PyYAML`.

```bash
git clone https://github.com/huocai250/Webscanner.git
cd Webscanner
pip install -r requirements.txt

# or install as a command
pip install .
webscanner --version
```

Optional: `pip install flask` for the Web UI; `pip install playwright` (+ browser) for headless/JavaScript templates.

## Quick start

```bash
# Full scan (normal mode: all modules, active checks)
python main.py https://example.com -y

# Passive mode (non-intrusive only)
python main.py https://example.com -y --passive

# Detection only (skip exploitation modules)
python main.py https://example.com -y --no-exploit

# Redact credentials in reports (reports are NOT redacted by default)
python main.py https://example.com -y --redact
```

## Modes and safety switches

- **Normal mode (default)** runs the full module set including active verification.
- `--passive` is truly passive: no PUT/DELETE, brute force or batch probing.
- `--no-exploit` disables exploitation modules; detection coverage is unchanged.
- Reports are **not redacted by default**; pass `--redact` to mask Authorization/Cookie and secrets.

## Reports

JSON, HTML, Markdown, CSV, PDF and SARIF 2.1.0. Use `--lang en` for English HTML/Markdown reports, `--report-title` / `--report-org` to customize, and the delivery bundle option to package report + evidence + raw traffic into one zip.

## PoC templates

8,595 runnable templates (sharded index, loads in under a second). Filter with `--poc`, `--poc-tags`, `--poc-severity`; lint with `tools/poc_lint.py`; update incrementally with `--update-pocs` (local patches are preserved via three-way merge). Five JavaScript/headless templates live in `pocs/unsupported/` and run through the optional Playwright headless executor when installed.

## Development

```bash
python -m pytest tests -q
```

See [docs/plugin-dev.md](docs/plugin-dev.md) for plugin and template development, and [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This tool is provided for authorized security testing and research. The author is not responsible for misuse. Always obtain written authorization before scanning any target.
