# Phish Analyzer

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/phish-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/phish-analyzer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A phishing analyzer for `.eml` emails, written in Python and **fully offline**:
it sends nothing anywhere, needs no API keys and has no external dependencies.

## Features

- **Headers**: mismatches between `From`, `Return-Path` and `Reply-To`, punycode
  domains, suspicious TLDs and brand impersonation in the display name.
- **Authentication**: reads SPF, DKIM and DMARC results from
  `Authentication-Results` and `Received-SPF`.
- **Links**: extracts URLs from text and HTML bodies and detects literal IPs,
  shorteners, punycode, embedded credentials, brands in subdomains, abused
  TLDs and anchor text that does not match the real destination.
- **Attachments**: executables, macro-enabled documents, HTML/XML, archives,
  double extensions and right-to-left override tricks.
- **Content**: urgency language, embedded HTML forms and password fields.
- **Score and verdict**: `low`, `medium`, `high` or `critical`, with a readable
  report or JSON output.

## Installation

Requires Python 3.10 or newer. Nothing to install:

```bash
git clone https://github.com/sixbloq/phish-analyzer.git
cd phish-analyzer
python -m phishanalyzer --help
```

Optionally install the `phishanalyzer` command on your PATH:

```bash
pip install -e .
```

## Usage

```bash
# Analyze one email
python -m phishanalyzer email.eml

# Several emails, showing only medium or worse findings
python -m phishanalyzer *.eml --min-severity medium

# Save the reports as JSON
python -m phishanalyzer suspicious.eml --json report.json
```

The exit code is `1` when any email gets a `high` or `critical` verdict, `2`
when a file could not be read, and `0` otherwise: usable in scripts and CI.

### Sample output

```
=== tests/fixtures/phishing.eml ===
Asunto:     URGENTE: tu cuenta será suspendida
De:         PayPal Security <service@paypal-secure-account.tk>
Enlaces:    3 | Adjuntos: 1
Veredicto:  CRÍTICO (puntuación: 71)

Hallazgos:
  [ALTO     ] auth        SPF = fail (falló la autenticación del remitente)
  [ALTO     ] auth        DMARC = fail (falló la autenticación del remitente)
  [ALTO     ] urls        El destino es una dirección IP literal  -> http://203.0.113.10/login.php
  ...
```

CLI messages are currently printed in Spanish.

## How it scores

Each finding adds points by severity: `low` 1, `medium` 3, `high` 7,
`critical` 12. The verdict depends on the total: 0–2 low, 3–9 medium, 10–19
high, 20 or more critical. It is a heuristic: a legitimate email can raise
warnings (e.g. a newsletter with shortener links), so treat the report as
support, not as a final judgement.

## Project structure

```
phish-analyzer/
├── phishanalyzer/
│   ├── parser.py      # .eml -> headers, body, attachments
│   ├── urls.py        # URL extraction and heuristics
│   ├── analyzer.py    # findings, scoring and verdict
│   ├── cli.py         # arguments and reports
│   └── __main__.py    # enables `python -m phishanalyzer`
├── tests/
│   ├── fixtures/      # sample emails (phishing and legitimate)
│   └── test_phishanalyzer.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Legal notice

Analyze only emails that reached you or that you have permission to inspect.
Do not use this tool to intercept third-party communications.

## License

MIT. See [LICENSE](LICENSE).
