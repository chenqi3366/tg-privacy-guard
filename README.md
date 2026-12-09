# tg-privacy-guard

[![CI](https://github.com/chenqi3366/tg-privacy-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/chenqi3366/tg-privacy-guard/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A **zero-dependency Python standard-library (stdlib-only)** Telegram notification and dead-man's switch library built around a **five-stage anti-bypass privacy funnel**.

Unattended financial, trading and infrastructure jobs leak in predictable ways. A traceback frame carries `password="…"`. A status template interpolates `balance` straight out of a config dict. A currency figure written in full-width digits or with a thousands separator slips past a `\d{9,}` regex. `tg-privacy-guard` intercepts the payload **before any HTTP request leaves the host** and answers one question: may this string travel?

## Verdicts

| Verdict | Meaning | Default behaviour |
|---|---|---|
| `ALLOW` | nothing matched | send unchanged |
| `MASK` | legitimate but identifying (share counts, `/home/<user>`) | **blocked**; use `redact()` to ship a masked copy |
| `BLOCK` | credential, account number or money magnitude | blocked |

`assert_safe()` fails closed on `MASK` as well as `BLOCK`, so the safe thing happens when nobody is looking. Callers that would rather keep the alert and drop the figure ask for the other policy explicitly.

## The five-stage funnel

1. **Normalise** — delete `Cf` codepoints (zero-width space, ZWNJ/ZWJ, soft hyphen, BOM, RTL override), fold compatibility forms with **NFKC** per codepoint, and fold non-ASCII decimal digits through `unicodedata.digit()`. Arabic-Indic `١٥٠٠٠٠` and full-width `１５０，０００` both become `150,000`. A character map is kept so masked spans still point at the right bytes of the original.
2. **Decode fan-out** — bounded (`depth=2`, ≤24 variants, ≤4 candidates per codec) over `url`, `unicode_escape`, `json`, `base64`, `base32`, `hex`, plus a whitespace-collapsed variant for line-wrapped secrets.
3. **Allow-list immunity** — runs *first* and unconditionally. Percentages, basis points, ISO dates/timestamps, run numbers, `@unit-prices` and named digests (`sha256:…`) are masked out before any blocking rule sees them. This is the zero-false-positive lever: a guard that cries wolf on `+9.03%` gets uninstalled inside a week.
4. **Entropy + signatures** — hard signatures (PEM private keys, Stripe `sk_live_`, GitHub `ghp_`/`github_pat_`, AWS `AKIA…`, Google `AIza…`, Slack `xox…-`, JWT `eyJ…`, xAI/Perplexity/HuggingFace/npm/GitLab/SendGrid, `Bearer …`) plus Shannon entropy ≥ 3.5 bits/char over tokens of ≥ 20 characters.
5. **Structure** — environment-style secret keys (`password=`, `api_key:`, …), URI credentials (`postgres://user:pass@host`), account numbers / spaced account numbers / IBAN, and **magnitude-evaluated** money. `1,234,567.89`, `1.234.567,89`, `1_234_567`, `1.23e6`, `0x12D687`, `1.2345M`, `1234.5万` and `(2,345,678.00)` all evaluate to a number before any threshold is applied — digit-run counting is never used.

## Fifteen bypass families covered

| ID | Bypass | Countermeasure |
|---|---|---|
| V1 | full-width / Arabic-Indic / Devanagari digits | NFKC + `unicodedata.digit()` |
| V2 | thousand separators, `1.234.567,89`, `1_234_567` | separator-aware numeric tokeniser |
| V3 | `1.23e6`, `0x12D687` | parse the magnitude, not the digit count |
| V4 | URL / Base64 / Base32 / hex tokens | bounded recursive decode + signature rescan |
| V5 | traceback leaking env vars, frame locals, home paths | `k=v` extractor + username masking |
| V6 | `postgres://user:pass@host` | dedicated URI-credential rule |
| V7 | JSON / `\uXXXX` escape obfuscation | JSON + `unicode_escape` decode layer |
| V8 | zero-width / soft-hyphen / RTL override | `Cf` stripping before normalisation |
| V9 | secrets wrapped across lines | whitespace-collapsed scan layer |
| V10 | balance disguised as a ticker (`cash 510300 cents`) | money cue revokes ticker immunity |
| V11 | `1.2345M`, `1234.5万`, `1.5亿` | scale-suffix multiplier before the threshold |
| V12 | spaced / prefixed / IBAN account numbers | space-collapsed account + IBAN rules |
| V13 | homoglyph key names (`раssword=…`) | scoped confusable folding on key labels |
| V14 | `(2,345,678.00)` accounting notation | parentheses and `DR`/`CR` count as money cues |
| V15 | telemetry false-positive DoS (`+9.03%`, `1.6 bps`) | allow-list immunity fires before blocking rules |

## Quick start

```python
from tg_privacy_guard import PrivacyGuard, SensitiveDataLeakError

guard = PrivacyGuard()

guard.evaluate("2026-12-07T09:31:00Z 600001 +9.03% @1.245 1.6 bps").verdict   # "ALLOW"
guard.evaluate("Total balance $125,000.50").verdict                            # "BLOCK"
guard.evaluate("Order 12000 shares filled").verdict                             # "MASK"
guard.evaluate("Order 12000 shares filled").redacted                            # "Order ***** shares filled"

try:
    guard.assert_safe("balance 1.23e6 overnight")
except SensitiveDataLeakError as exc:
    print(exc)   # BLOCK:money-amount[V3] (********)
```

### Notifier

```python
from tg_privacy_guard import TelegramNotifier, ping_healthcheck

# Drop violating messages (default).
notifier = TelegramNotifier(error_log="logs/notify_audit.log")

# ...or keep the alert and ship a masked copy instead.
redacting = TelegramNotifier(on_violation="redact", error_log="logs/notify_audit.log")

notifier.send("Daily check OK | Allocation: CORE 60.0% / HEDGE 40.0% | Drift +0.4%")
notifier.send("Account ID: 987654321 balance $150,000")   # -> False, logged masked

ping_healthcheck(base_url="https://hc-ping.example/your-uuid", stage="success", summary="OK")
```

### Audit trail

A privacy guard's own log must not become the leak it was hired to prevent. Every record is exactly four fields — verdict, reason, attack vector, `sha256(raw)` — so a block can be correlated with the payload that triggered it without the payload ever touching disk.

```
[2026-12-07 09:31:02 UTC] PRIVACY_BLOCK verdict=BLOCK reason=money-amount vector=V2 sha256=4f1c…9ab2
```

### CLI

```bash
python -m tg_privacy_guard demo                 # replay the synthetic attack matrix
python -m tg_privacy_guard scan --text "balance $1,000,000"
python -m tg_privacy_guard scan --file payload.txt --json
some-job | python -m tg_privacy_guard scan      # exit 0 = ALLOW, 1 = MASK, 2 = BLOCK
```

## Strict tier

The balanced defaults let small figures through (`bal_min=1000`, `share_min=1000`), because a daily report that says `$5.00 in fees` is not a leak. Live trading alerts usually want the opposite:

```python
from tg_privacy_guard import GuardConfig, PrivacyGuard

guard = PrivacyGuard(config=GuardConfig.strict())   # bal_min=0, share_min=1
guard.evaluate("balance $5.00").verdict             # "BLOCK"
```

| Knob | Default | Effect |
|---|---|---|
| `bal_min` | `1000.0` | minimum money magnitude worth blocking |
| `share_min` | `1000.0` | minimum share count worth masking |
| `entropy_threshold` | `3.5` | bits/char before a long token is treated as a secret |
| `min_token_len` | `20` | shortest token the entropy axis looks at |
| `max_decode_depth` | `2` | decode recursion depth |

## Honest limitations

- **No network, no vendor list.** This is a shape-and-statistics guard, not a secret-scanning service. It cannot know that a particular opaque 24-character string is *your* API key; it knows the shapes those keys take.
- **Entropy has a residual false-positive band.** Long CamelCase identifiers containing digits can exceed 3.5 bits/char. Two mitigations ship by default — snake_case identifiers, filesystem paths and named digests are exempt — but if your telemetry is full of long synthetic identifiers, raise `entropy_threshold` rather than disabling the axis.
- **The whitespace-collapsed layer runs credential rules only.** Deleting spaces between ordinary words manufactures high-entropy tokens out of plain English, so statistics are meaningless on that layer; it exists to expose split signatures, nothing more.
- **`MASK` and `BLOCK` are both failures by default.** If you want the redacted message rather than no message, say so with `on_violation="redact"` or `guard.redact()`.
- **Detection is per-payload.** The guard sees one string at a time; it does not correlate across messages.

## Benchmarks

`python benchmarks/bench.py --markdown`. Measured in-process on the machine that
wrote this release — **CPython 3.13.14, Windows 11, no network involved**. These
are single-process numbers on a warm guard instance, not a promise about your
hardware.

| Metric | Value |
|---|---|
| Clean payload | 81.5 µs mean, 113.7 µs p95 |
| Attack payload (decode fan-out engaged) | 93.8 µs mean, 133.5 µs p95 |
| Clean throughput | 12,271 payloads/s |
| Telemetry false positives | 0.0% over 10,000 synthetic samples (0.87 s) |

CI runs `bench.py --quick` on every job so a performance or false-positive
regression shows up as a red build rather than as a surprise in production.

## Running tests

```bash
pip install -e ".[dev]"
pytest -v
```

The suite carries **87 tests**, including a fixed matrix of 25 synthetic adversarial cases (5 telemetry `ALLOW`, 2 `MASK`, 18 `BLOCK`), a **10,000-sample property fuzz** that pins telemetry false positives at 0.0%, and an AST check that the package imports nothing outside the standard library.

Every payload in the test suite is synthetic. The six-digit codes used as examples (`600001`, `000001`, `510300`) are shape-identical placeholders, not holdings.

## License

MIT
