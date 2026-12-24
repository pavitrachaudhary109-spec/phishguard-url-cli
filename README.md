# PhishGuard URL CLI

A lightweight, **100% offline** heuristic phishing URL analyzer built with the Python standard library. It scores suspicious URLs from `0–100`, explains every triggered rule, and supports batch scanning and JSON output — without sending links or making network requests.

[![CI](https://github.com/pavitrachaudhary109-spec/phishguard-url-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/pavitrachaudhary109-spec/phishguard-url-cli/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-None_(stdlib)-22C55E?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)

---

## Why This Exists

Suspicious links in SMS messages, emails, and chats often rely on structural tricks — lookalike brand names, raw IP addresses, `@` authority obfuscation, punycode domains, URL shorteners, and urgency keywords. Inspecting those signals **locally** keeps potentially sensitive URLs off third-party services.

> **Disclaimer:** PhishGuard is a heuristic educational/defensive tool, not a replacement for browser Safe Browsing or full threat-intelligence feeds. A `LOW` score does not guarantee a site is safe.

## Features

- **Zero external dependencies** — runs on Python 3.10+ stdlib only.
- **13 explainable heuristic checks:**
  - Unencrypted HTTP scheme
  - `@` userinfo obfuscation
  - IPv4 / IPv6 literal hosts
  - Punycode (`xn--`) IDN warning
  - Excessive subdomain nesting
  - Commonly abused TLDs
  - URL shorteners
  - Excessive hyphenation
  - Basic leet-speak brand lookalike detection (e.g., `paypa1`, `g00gle`, `micros0ft`)
  - Non-standard / invalid ports
  - Unusual URL length
  - Heavy or nested percent-encoding
  - Category-capped phishing keyword cues
- **Batch mode** (`--file urls.txt`), **structured JSON output** (`--json`), and **CI-friendly exit codes** (`--fail-on medium|high`).
- **Unit-tested** with `unittest` and automated GitHub Actions CI.

## Project Structure

```text
phishguard-url-cli/
├── phishguard/
│   ├── __init__.py     # Public package exports
│   ├── __main__.py     # Enables `python -m phishguard`
│   ├── analyzer.py     # Offline heuristic scoring engine
│   └── cli.py          # argparse CLI & formatters
├── tests/
│   └── test_analyzer.py
├── .github/workflows/
│   └── ci.yml          # Automated tests on push & PR
├── pyproject.toml
├── LICENSE
└── README.md
```

## Quick Start

```bash
git clone https://github.com/pavitrachaudhary109-spec/phishguard-url-cli.git
cd phishguard-url-cli

# Analyze a single URL
python -m phishguard "https://github.com/pavitrachaudhary109-spec"

# Analyze a suspicious sample URL as JSON (uses RFC 5737 documentation IP)
python -m phishguard --json "http://192.0.2.10:8080/login/verify"

# Scan a batch file and exit 2 if any URL is HIGH risk
python -m phishguard --file urls.txt --fail-on high
```

Or install locally as a command:
```bash
pip install .
phishguard "https://example.com"
```

## Sample Output

```text
URL:        http://192.0.2.10:8080/login/verify
Hostname:   192.0.2.10
Risk Score: 64/100 (HIGH)
Findings:
  - [LOW   ] (+10) Uses unencrypted HTTP instead of HTTPS.
  - [HIGH  ] (+28) Uses a raw IP address instead of a registered domain name.
  - [MEDIUM] (+12) Uses non-standard port 8080 instead of 80 or 443.
  - [MEDIUM] (+14) Contains phishing-associated keyword(s): login, verify.
Advice:     Avoid opening this link or entering credentials, OTPs, or payment details. Navigate directly to the official website or app instead.
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Future Roadmap

- Optional allowlist/custom brand rules via JSON config file
- CSV report export for bulk triage
- Integration with the on-device pipeline in [Nexora.AI](https://github.com/pavitrachaudhary109-spec/Nexora.AI)

## License

MIT — Copyright (c) 2026 [Pavitra Chaudhary](https://github.com/pavitrachaudhary109-spec).
