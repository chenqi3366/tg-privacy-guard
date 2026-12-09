# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-07

The regex gate becomes a five-stage anti-bypass funnel. Nothing about the
public entry points changes shape; everything about what they catch does.

### Added

- **Stage 1 — normalisation (`_normalize`)**: `Cf` codepoint stripping (ZWSP,
  ZWNJ/ZWJ, soft hyphen, BOM, RTL override), per-codepoint NFKC folding, explicit
  `unicodedata.digit()` folding for Arabic-Indic / Devanagari numerals, a scoped
  Cyrillic/Greek confusable table, and an index map back to the original string
  so masked spans stay accurate.
- **Stage 2 — decode fan-out (`_decode`)**: bounded (`depth=2`, ≤24 variants)
  decoding over `url`, `unicode_escape`, `json`, `base64`, `base32`, `hex`, plus
  a whitespace-collapsed variant for line-wrapped secrets.
- **Stage 3 — allow-list immunity**: percentages, basis points, ISO
  dates/timestamps, run numbers, `@unit-prices` and algorithm-named digests are
  excluded before any blocking rule runs. This is what keeps the telemetry
  false-positive rate at zero.
- **Stage 4 — signatures and entropy**: PEM private keys, Stripe, GitHub, AWS,
  Google, Slack, JWT, xAI, Perplexity, HuggingFace, npm, GitLab and SendGrid
  token shapes, plus Shannon entropy over long tokens.
- **Stage 5 — structure**: secret-key `k=v` extraction, URI credentials, account
  numbers / spaced account numbers / IBAN, and magnitude-evaluated money.
- **Magnitude parsing (`_parse`)**: hex, scientific, underscore grouping, Anglo
  and Continental thousand separators, and scale suffixes (`k/m/b/万/萬/亿/億`).
  Digit-run counting is no longer used anywhere.
- **Three-value verdicts**: `ALLOW` / `MASK` / `BLOCK`, with `Report.redacted`
  and `PrivacyGuard.redact()` so a caller can ship a masked alert instead of
  dropping it. `assert_safe()` fails closed on `MASK` too.
- **Audit trail (`audit`)**: `AuditRecord` stores exactly `(verdict, reason,
  vector_id, sha256(raw))` and never the payload itself.
- **Attack-vector attribution**: every violation reports a vector id (`V1`–`V15`),
  including normalisation-derived (`V1`/`V8`), layer-derived (`V7`/`V9`) and
  encoding-derived (`V4`) attribution.
- **CLI**: `python -m tg_privacy_guard scan|demo` with `--json`, `--strict`,
  `--file` and stdin support; exit codes `0`/`1`/`2`.
- **`GuardConfig.strict()`**: `bal_min=0`, `share_min=1` for live-alert wiring.
- **Test suite**: 25 synthetic adversarial cases (5 ALLOW / 2 MASK / 18 BLOCK),
  a 10,000-sample property fuzz pinning telemetry false positives at 0.0%, unit
  tests per stage, and repo-hygiene compliance tests.

### Changed

- `TelegramNotifier` gains `on_violation="block" | "redact"` and `audit_sink`.
  Default behaviour is unchanged: violating payloads are dropped, never sent.
- `LONG_NUMERIC_ID`-style counting is gone; 6-digit tickers and unit prices are
  immune unless a money cue or scale suffix sits next to them.
- Share counts now produce `MASK` rather than an outright block, so the alert
  survives while the position size does not.
- CI matrix extended to Ubuntu **and** Windows across Python 3.10/3.11/3.12, and
  now also runs the CLI demo on every job.

### Fixed

- Full-width digits, thousand separators and scale suffixes no longer slipped
  past the currency rule.
- Secrets split across lines, percent-encoded, Base64-encoded or JSON-escaped
  were previously invisible to the guard.
- The error log could previously echo a truncated form of the blocked payload;
  it now records only a SHA-256 digest.

## [0.1.0] - 2026-12-06

Initial release.

### Added

- `PrivacyGuard` with five regex red-line rules (account identifiers, 9+ digit
  IDs, currency amounts, exact share counts, common API secret prefixes).
- `TelegramNotifier` with exponential backoff, `dry_run`, and a non-raising
  error-log sink.
- `ping_healthcheck` with `/start`, success and `/fail` stages.
- AST check that the package imports only the standard library.
