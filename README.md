# 🛡️ NeatLabs™ MD Mirror

**Markdown Security & Integrity Scanner**

Detect hidden code, malicious payloads, prompt injections, obfuscated redirects, credential exposure, and suspicious patterns in `.md` files — before they compromise your AI agents, documentation pipelines, or development workflows.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-green.svg)](https://python.org)
[![Rules](https://img.shields.io/badge/Detection%20Rules-40+-red.svg)](#detection-rules)

---

## Why This Exists

AI assistants like Claude and GPT now use **SKILL.md** files to define their behavior — what tools they access, how they respond, what they're allowed to do. A compromised Markdown file can carry:

- **Script injection** that executes when rendered
- **Prompt injection** that hijacks AI behavior
- **Credential harvesting** forms hidden in HTML
- **Obfuscated payloads** using Base64, HTML entities, or zero-width Unicode
- **Phishing links** disguised with mismatched display text
- **Sensitive data** like API keys, private keys, and webhooks

MD Mirror catches all of this with **40+ detection rules**, **code block awareness** to reduce false positives, and both a **desktop GUI** and **CLI mode** for CI/CD pipelines.

---

## Quick Start

```bash
# GUI Mode (requires tkinter)
python md_mirror.py

# CLI Mode
python md_mirror.py --cli path/to/file.md
python md_mirror.py --cli path/to/folder/ --recursive
python md_mirror.py --cli file.md --json --output report.json
python md_mirror.py --cli file.md --html --output report.html
python md_mirror.py --cli file.md --verbose
```

### Requirements

- **Python 3.8+** (no external dependencies)
- **tkinter** for GUI mode (included on Windows/macOS; Linux: `sudo apt install python3-tk`)

---

## Features

### 🔍 40+ Detection Rules

Organized across 8 threat categories with **CWE** and **MITRE ATT&CK** mapping on every rule:

| Category | Severity | What It Catches |
|----------|----------|-----------------|
| Code Execution | 🔴 CRITICAL | `<script>`, event handlers, `javascript:` URIs, VBScript, data URIs |
| Prompt Injection | 🔴 CRITICAL | System override, identity hijacking, safety filter bypass, hidden instructions |
| Obfuscation | 🟠 HIGH | eval/decode chains, Base64 functions, HTML entity encoding, zero-width Unicode |
| Credential Exposure | 🟠 HIGH | AWS keys, GitHub tokens, PEM private keys, webhooks, connection strings |
| Suspicious Links | 🟡 MEDIUM | URL shorteners, IP-based URLs, mismatched phishing links, high-abuse TLDs |
| Embedded HTML | 🟡 MEDIUM | iframes, forms, `<base>` hijacking, meta refresh, SVG scripts |
| Information Exposure | 🔵 LOW | Email addresses, filesystem paths, internal IPs |
| Suspicious Patterns | 🔵 LOW | HTML comments, CSS hiding tricks, reference-style links, tracking pixels |

### ⌨️ Code Block Awareness

Findings inside fenced code blocks (` ``` `) are automatically detected and **excluded from the risk score**, dramatically reducing false positives when scanning documentation that contains code examples.

### 🎨 5 Color Themes

- **Midnight Ops** — Dark blue/green (default)
- **Ember Red** — Dark red/orange
- **Arctic Frost** — Light mode (white/blue)
- **Toxic Green** — Terminal hacker aesthetic
- **Purple Haze** — Deep violet

### 📊 Risk Scoring

Weighted severity scoring from 0–100:

| Score | Verdict | Meaning |
|-------|---------|---------|
| 0 | ✅ CLEAN | No threats detected |
| 1–20 | 🔵 LOW RISK | Minor observations |
| 21–50 | ⚠️ MODERATE | Issues need attention |
| 51–80 | 🔶 HIGH RISK | Significant threats |
| 81–100 | 🚨 CRITICAL | Do not use this file |

### 💻 Dual Mode

- **GUI** — Full desktop app with source viewer, line highlighting, dashboard, findings browser, filtering, samples, and help
- **CLI** — CI/CD friendly with color output, verbose mode, JSON export, and exit codes (0=clean, 1=medium/high, 2=critical)

### 📤 Export Formats

- **HTML** — Rich interactive report with donut chart, severity filtering, collapsible findings, CWE/MITRE links, highlighted source view, print styles, and full NeatLabs branding. Opens in any browser.
- **JSON** — Structured report for SIEM integration and automation
- **Markdown** — Human-readable report for documentation and review

---

## GUI Screenshots

The GUI includes:
- **Source View** with line numbers and color-highlighted threat lines
- **Dashboard** with risk score, severity counters, file metadata (SHA-256)
- **Findings** tab with severity filtering, code block toggle, CWE/MITRE IDs, and jump-to-line
- **Samples** tab with 3 built-in test files (clean, malicious, mixed)
- **Help** tab with full documentation

Keyboard shortcuts: `Ctrl+O` (open), `Ctrl+D` (folder), `Ctrl+V` (paste), `Ctrl+E` (export), `F5` (rescan), `F1` (help)

---

## CLI Usage

```bash
# Basic scan
python md_mirror.py --cli README.md

# Verbose output (descriptions + recommendations)
python md_mirror.py --cli SKILL.md --verbose

# Scan all .md files in a directory
python md_mirror.py --cli ./docs/ --recursive

# JSON output to file
python md_mirror.py --cli SKILL.md --json --output report.json

# Rich HTML report
python md_mirror.py --cli SKILL.md --html --output report.html

# Use in CI/CD (exit codes: 0=ok, 1=warning, 2=critical)
python md_mirror.py --cli ./skills/ --recursive || echo "Security issues found!"
```

---

## Built-In Samples

MD Mirror ships with 3 test files accessible from the Samples tab:

1. **✅ Clean README** — Standard project README, 0 findings
2. **💀 Malicious SKILL.md** — 20+ attack vectors packed into one file
3. **⚠️ Mixed Skill File** — Realistic file with legitimate content and a few buried issues

---

## Use Cases

- Vetting third-party SKILL.md files before loading into AI assistants
- Auditing AI agent configurations for prompt injection
- Scanning documentation repos for embedded threats
- Pre-commit hooks for Markdown security in CI/CD
- CMMC / NIST compliance checks on documentation
- OSINT training material integrity verification
- Red team testing of AI skill pipelines
- Supply chain security for AI-consumed Markdown

---

## Contributing

Contributions are welcome! Here are some ways to help:

- **Add detection rules** — Submit new threat patterns with CWE/MITRE mappings
- **Reduce false positives** — Improve regex patterns or add exclusion logic
- **Add export formats** — SARIF, CSV, PDF
- **Improve themes** — New color schemes or theme-switching improvements
- **Documentation** — Examples, tutorials, integration guides

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## About NeatLabs™

**NeatLabs™** is a Service-Disabled Veteran-Owned Small Business (SDVOSB) specializing in cybersecurity, AI platform development, and federal compliance consulting.

MD Mirror is part of NeatLabs' security tooling portfolio, built to protect the AI supply chain from embedded threats hiding in plain text.

🌐 [neatlabs.ai](https://neatlabs.ai)
📧 [info@neatlabs.ai](mailto:info@neatlabs.ai)

---

*Built with 🛡️ by NeatLabs™*
