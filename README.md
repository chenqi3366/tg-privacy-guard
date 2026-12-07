# tg-privacy-guard

[![CI](https://github.com/chenqi3366/tg-privacy-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/chenqi3366/tg-privacy-guard/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A **zero-dependency Python standard-library** Telegram notification and dead-man's switch library designed with a **hard pre-flight privacy red-line gate**.

When running unattended financial, trading, or infrastructure automations, it is dangerously easy for an exception traceback or status template to accidentally push an account ID, exact currency balance, share count, or API token into a chat channel. `tg-privacy-guard` intercepts and blocks sensitive payloads **before any HTTP request leaves the host**, and redacts matched characters even inside local error logs.

## Features

- **Zero Third-Party Dependencies**: Pure Python stdlib (`urllib.request`, `re`, `json`, `time`) verified via AST check in CI.
- **Pre-Flight Privacy Red-Line Gate (`PrivacyGuard`)**:
  - Blocks account identifiers, 9+ digit IDs, currency amounts (`$`, `€`, `£`, `¥`, `USD`/`EUR`/`CNY`), exact share/lot counts, and common API secret prefixes.
  - Allows clean percentage weights, unit prices, dates (`YYYY-MM-DD` / `YYYYMMDD`), bps metrics, and run numbers with zero false positives.
  - Supports custom user-defined regex rules.
- **Resilient Delivery (`TelegramNotifier`)**: Exponential backoff retries, `dry_run` mode, and non-raising error log sinks so notification glitches never crash primary batch jobs.
- **3-Stage Dead-Man's Switch (`ping_healthcheck`)**: Native support for `/start`, success summary, and `/fail` pings.

## Quick Start

```python
from tg_privacy_guard import TelegramNotifier, ping_healthcheck

notifier = TelegramNotifier(error_log="logs/notify_error.log")

# Clean telemetry passes:
notifier.send("Daily check OK | Allocation: CORE 60.0% / HEDGE 40.0% | Drift +0.4%")

# Accidental sensitive data is blocked BEFORE hitting Telegram:
notifier.send("Account ID: 987654321 balance $150,000")  # -> returns False, logged redacted

ping_healthcheck(base_url="https://hc-ping.example/your-uuid", stage="success", summary="OK")
```

## Running Tests

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT
