"""Offensive test matrix for the v0.2.0 funnel.

Exactly 25 adversarial cases, all built from synthetic data:

* 5 ``PASS``  -- legitimate telemetry that must produce zero false positives
* 2 ``MASK``  -- identifying but legitimate; redacted, not suppressed
* 18 ``BLOCK`` -- one per bypass family from the red-team audit

The 6-digit codes used here (``600001``, ``510300``, ``000001``) are synthetic
placeholders chosen because they are shape-identical to real tickers. Nothing
in this file comes from a live portfolio, an account statement or an API key.
"""
from __future__ import annotations

import base64
from pathlib import Path
import random
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from tg_privacy_guard import GuardConfig, PrivacyGuard, SensitiveDataLeakError  # noqa: E402


def verdict_of(text: str, guard: PrivacyGuard | None = None) -> str:
    return (guard or PrivacyGuard()).evaluate(text).verdict


# --------------------------------------------------------------------------
# 5 PASS -- telemetry immunity (V15)
# --------------------------------------------------------------------------

PASS_CASES: tuple[tuple[str, str], ...] = (
    (
        "V15-ticker-pct-price-bps-iso",
        "2026-12-07T09:31:00Z 600001 +9.03% @1.245 1.6 bps",
    ),
    (
        "V15-negative-pct-date",
        "Drawdown -3.75% on 2026-12-06",
    ),
    (
        "V15-unit-price",
        "Limit order @12.3456 filled",
    ),
    (
        "V15-bps-only",
        "Slippage 2.4 bps across 3 legs",
    ),
    (
        "V15-bare-tickers",
        "Watchlist 600001 000001 510300",
    ),
)


@pytest.mark.parametrize("name,text", PASS_CASES, ids=[case[0] for case in PASS_CASES])
def test_telemetry_immunity_has_zero_false_positives(name: str, text: str) -> None:
    guard = PrivacyGuard()
    report = guard.evaluate(text)
    assert report.verdict == "ALLOW", f"{name}: {[v.describe() for v in report.violations]}"
    assert guard.assert_safe(text) == text


# --------------------------------------------------------------------------
# 2 MASK -- identifying, but the alert is still worth sending
# --------------------------------------------------------------------------

MASK_CASES: tuple[tuple[str, str, str], ...] = (
    ("V5-home-directory", "/home/jdoe/strategies/run.py crashed", "jdoe"),
    ("V2-share-count", "Order 12000 shares filled at open", "12000"),
)


@pytest.mark.parametrize("name,text,secret", MASK_CASES, ids=[case[0] for case in MASK_CASES])
def test_masking_cases_redact_instead_of_blocking(name: str, text: str, secret: str) -> None:
    report = PrivacyGuard().evaluate(text)
    assert report.verdict == "MASK", f"{name}: {[v.describe() for v in report.violations]}"
    assert secret not in report.redacted
    assert "*" in report.redacted
    # Fails closed by default: MASK raises too unless the caller asks to redact.
    with pytest.raises(SensitiveDataLeakError):
        PrivacyGuard().assert_safe(text)


# --------------------------------------------------------------------------
# 18 BLOCK -- one per bypass family
# --------------------------------------------------------------------------

_SYNTHETIC_B64_SECRET = base64.b64encode(b"sk_live_9f3b7c21ab4d8e6f").decode("ascii")

BLOCK_CASES: tuple[tuple[str, str, str], ...] = (
    # V1 -- Unicode digit folding
    ("V1-fullwidth", "\u4f59\u989d\uff1a\uffe5\uff11\uff15\uff10\uff0c\uff10\uff10\uff10\uff0e\uff10\uff10", "V1"),
    ("V1-arabic-indic", "balance \u0661\u0665\u0660\u0660\u0660\u0660 USD", "V1"),
    # V2 -- separators
    ("V2-comma-grouping", "Total 1,234,567.89 CNY settled", "V2"),
    ("V2-continental-grouping", "Total 1.234.567,89 EUR settled", "V2"),
    ("V2-underscore-grouping", "Total 1_234_567 RMB settled", "V2"),
    # V3 -- parsed magnitude, not digit-run length
    ("V3-scientific", "balance 1.23e6 overnight", "V3"),
    ("V3-hexadecimal", "balance 0x12D687 overnight", "V3"),
    # V11 -- scale suffixes
    ("V11-mega-suffix", "1.2345M CNY transferred", "V11"),
    ("V11-wan-suffix", "1234.5\u4e07\u5230\u8d26", "V11"),
    # V14 -- accounting notation
    ("V14-parenthesised-loss", "PnL (2,345,678.00) at close", "V14"),
    # V10 -- a balance wearing a ticker costume
    ("V10-ticker-shaped-balance", "cash 510300 cents", "V10"),
    # V4 -- encoded credentials
    ("V4-base64-secret", f"payload {_SYNTHETIC_B64_SECRET} end", "V4"),
    ("V4-url-encoded-pem", "blob=-----BEGIN%20RSA%20PRIVATE%20KEY-----", "V4"),
    # V7 -- escape obfuscation
    ("V7-json-unicode-key", '{"\\u0070assword": "hunter2"}', "V7"),
    # V8 -- zero-width injection
    ("V8-zero-width", "sk_live_\u200b9f3b7c21ab4d8e6f", "V8"),
    # V9 -- line-wrapped secret
    ("V9-wrapped-secret", "credential sk_live_9f3b7c21\nab4d8e6f9c leaked", "V9"),
    # V5 -- traceback / env leak
    (
        "V5-traceback-env-leak",
        'Traceback (most recent call last):\n  File "/home/jdoe/run.py", line 12\n'
        '    client.send(password="hunter2", api_key="abcd1234efgh")',
        "V5",
    ),
    # V12 -- account identifiers
    ("V12-spaced-account-id", "account id: U8 84 13 27 65", "V12"),
)


@pytest.mark.parametrize(
    "name,text,vector", BLOCK_CASES, ids=[case[0] for case in BLOCK_CASES]
)
def test_adversarial_payloads_are_blocked(name: str, text: str, vector: str) -> None:
    guard = PrivacyGuard()
    report = guard.evaluate(text)
    assert report.verdict == "BLOCK", f"{name}: {[v.describe() for v in report.violations]}"
    assert any(
        violation.vector == vector for violation in report.violations
    ), f"{name}: expected vector {vector}, saw {[v.vector for v in report.violations]}"
    with pytest.raises(SensitiveDataLeakError):
        guard.assert_safe(text)


# --------------------------------------------------------------------------
# Remaining vectors that deserve their own focused assertions
# --------------------------------------------------------------------------

def test_uri_credentials_are_blocked() -> None:
    report = PrivacyGuard().evaluate("dsn=postgres://admin:s3cr3t@10.0.0.5:5432/prod")
    assert report.verdict == "BLOCK"
    assert any(violation.rule == "uri-credentials" for violation in report.violations)


def test_homoglyph_key_label_is_folded() -> None:
    # "password" spelled with Cyrillic er + a.
    payload = "\u0440\u0430ssword=hunter2"
    report = PrivacyGuard().evaluate(payload)
    assert report.verdict == "BLOCK"
    assert any(violation.vector == "V13" for violation in report.violations)


def test_iban_is_blocked() -> None:
    report = PrivacyGuard().evaluate("wire to GB82 WEST 1234 5698 7654 32 today")
    assert report.verdict == "BLOCK"
    assert any(violation.rule == "iban" for violation in report.violations)


def test_strict_tier_blocks_small_amounts() -> None:
    guard = PrivacyGuard(config=GuardConfig.strict())
    assert guard.evaluate("balance $5.00").verdict == "BLOCK"
    assert guard.evaluate("filled 1 share").verdict == "MASK"
    # The balanced tier deliberately lets small figures through.
    assert PrivacyGuard().evaluate("balance $5.00").verdict == "ALLOW"


def test_redacted_payload_contains_no_digits_of_the_secret() -> None:
    report = PrivacyGuard().evaluate("Total balance $125,000.50 today")
    assert report.verdict == "BLOCK"
    for token in ("125", "000", "50"):
        assert token not in report.redacted
    assert "$**********" in report.redacted


# --------------------------------------------------------------------------
# Property fuzz: 10,000 synthetic telemetry messages, zero false positives
# --------------------------------------------------------------------------

TICKERS: tuple[str, ...] = ("600001", "000001", "510300", "159915", "588000")
ETFS: tuple[str, ...] = ("ETF_A", "ETF_B", "CORE", "HEDGE", "CASH_EQ")
TEMPLATES: tuple[str, ...] = (
    "[run #{run}] {ts} {ticker} {pct:+.2f}% @{price:.4f}",
    "{date} {etf} weight {weight:.2f}% drift {pct:+.2f}%",
    "engine ok | {ts} | fill @{price:.4f} | slip {bps:+.1f} bps | run #{run}",
    "watchlist {ticker} {ticker2} | {pct:+.2f}% | {bps:.1f} bps",
    "{date}T{hh:02d}:{mm:02d}:00Z heartbeat ok | {etf} {weight:.1f}%",
)


def _telemetry_corpus(count: int, seed: int = 20261207) -> list[str]:
    rng = random.Random(seed)
    corpus: list[str] = []
    for index in range(count):
        template = TEMPLATES[index % len(TEMPLATES)]
        corpus.append(
            template.format(
                run=rng.randint(1, 9999),
                ts=f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T"
                f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z",
                date=f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                hh=rng.randint(0, 23),
                mm=rng.randint(0, 59),
                ticker=rng.choice(TICKERS),
                ticker2=rng.choice(TICKERS),
                etf=rng.choice(ETFS),
                pct=rng.uniform(-9.9, 9.9),
                price=rng.uniform(0.5, 9.9),
                weight=rng.uniform(0.0, 100.0),
                bps=rng.uniform(-99.0, 99.0),
            )
        )
    return corpus


def test_fuzz_10k_telemetry_samples_have_zero_false_positives() -> None:
    guard = PrivacyGuard()
    corpus = _telemetry_corpus(10_000)
    offenders: list[tuple[str, list[str]]] = []
    for message in corpus:
        report = guard.evaluate(message)
        if not report.ok:
            offenders.append((message, [v.describe() for v in report.violations]))
            if len(offenders) >= 5:
                break
    assert not offenders, f"false positives at rate >0%: {offenders}"


def test_fuzz_corpus_is_non_degenerate() -> None:
    corpus = _telemetry_corpus(200)
    assert len(set(corpus)) > 150
    assert all(len(message) > 10 for message in corpus)
