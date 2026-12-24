# env-guard

Zero-dependency `.env` security scanner, drift checker & validator CLI with JSON and SARIF output.

[![CI](https://github.com/Orcunboyuk/env-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Orcunboyuk/env-guard/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Features
- Detects leaked secrets (AWS, GitHub tokens, OpenAI, Stripe, Slack, Google API keys, private keys, JWTs, credentialed URLs) with **automatic redaction**.
- Flags syntax issues, unclosed quotes, duplicate keys, and unquoted whitespace.
- Compares `.env` against `.env.example` (`diff`) for missing, extra, or empty keys.
- Exports **text**, **JSON**, and **SARIF 2.1.0** (for GitHub Code Scanning).

## Usage
```bash
pip install -e .
env-guard scan .env
env-guard scan .env --format sarif
env-guard diff .env .env.example --fail-on-missing
```
