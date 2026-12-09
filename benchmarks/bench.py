"""Latency/throughput benchmark for the privacy funnel.

Run with ``python benchmarks/bench.py`` for a plain listing, ``--markdown`` for
a table, ``--json`` for machine-readable output and ``--quick`` for a faster
pass in CI.

Everything is measured in-process against synthetic payloads. No network call
is made: the funnel is the thing under test, not Telegram.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from tg_privacy_guard import PrivacyGuard  # noqa: E402

CLEAN_SAMPLES: tuple[str, ...] = (
    "2026-12-07T09:31:00Z 600001 +9.03% @1.245 1.6 bps",
    "[run #42] 2026-12-07 600001 +1.20% @3.4500",
    "2026-12-07 ETF_A weight 68.10% drift +0.42%",
    "engine ok | 2026-12-07T09:31:00Z | fill @1.2450 | slip -1.5 bps | run #7",
    "watchlist 600001 000001 510300 | +0.83% | 2.4 bps",
)

ATTACK_SAMPLES: tuple[str, ...] = (
    "\u4f59\u989d\uff1a\uffe5\uff11\uff15\uff10\uff0c\uff10\uff10\uff10\uff0e\uff10\uff10",
    "Total 1.234.567,89 EUR settled",
    "blob=-----BEGIN%20RSA%20PRIVATE%20KEY-----",
    'Traceback: send(password="hunter2", api_key="abcd1234efgh")',
    "credential sk_live_9f3b7c21\nab4d8e6f9c leaked",
)

TICKERS: tuple[str, ...] = ("600001", "000001", "510300", "159915", "588000")
ETFS: tuple[str, ...] = ("ETF_A", "ETF_B", "CORE", "HEDGE", "CASH_EQ")


def _telemetry_corpus(count: int, seed: int = 20261207) -> list[str]:
    """Shape-identical stand-in for a real pipeline's alert traffic."""
    rng = random.Random(seed)
    templates: tuple[str, ...] = (
        "[run #{run}] {ts} {ticker} {pct:+.2f}% @{price:.4f}",
        "{date} {etf} weight {weight:.2f}% drift {pct:+.2f}%",
        "engine ok | {ts} | fill @{price:.4f} | slip {bps:+.1f} bps | run #{run}",
        "watchlist {ticker} {ticker2} | {pct:+.2f}% | {bps:.1f} bps",
        "{date}T{hh:02d}:{mm:02d}:00Z heartbeat ok | {etf} {weight:.1f}%",
    )
    corpus: list[str] = []
    for index in range(count):
        template = templates[index % len(templates)]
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


def _times_us(callable_, payloads: tuple[str, ...], iterations: int) -> tuple[float, float]:
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        for payload in payloads:
            callable_(payload)
        samples.append((time.perf_counter() - started) * 1_000_000 / len(payloads))
    ordered = sorted(samples)
    return statistics.mean(samples), ordered[max(0, int(len(ordered) * 0.95) - 1)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="tg-privacy-guard funnel benchmark")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--quick", action="store_true", help="fewer iterations, 2k fuzz samples")
    args = parser.parse_args(argv)

    iterations = 200 if args.quick else 1000
    fuzz_samples = 2_000 if args.quick else 10_000

    guard = PrivacyGuard()
    evaluate = guard.evaluate

    clean_mean, clean_p95 = _times_us(evaluate, CLEAN_SAMPLES, iterations)
    attack_mean, attack_p95 = _times_us(evaluate, ATTACK_SAMPLES, iterations)

    corpus = _telemetry_corpus(fuzz_samples)
    started = time.perf_counter()
    false_positives = sum(0 if evaluate(message).ok else 1 for message in corpus)
    fuzz_elapsed = time.perf_counter() - started

    result = {
        "python": platform.python_version(),
        "platform": platform.platform(terse=True),
        "clean_payload_mean_us": round(clean_mean, 2),
        "clean_payload_p95_us": round(clean_p95, 2),
        "attack_payload_mean_us": round(attack_mean, 2),
        "attack_payload_p95_us": round(attack_p95, 2),
        "clean_throughput_per_sec": round(1_000_000 / clean_mean),
        "fuzz_samples": fuzz_samples,
        "fuzz_false_positive_rate": false_positives / fuzz_samples,
        "fuzz_elapsed_s": round(fuzz_elapsed, 2),
    }

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    if args.markdown:
        print("| Metric | Value |")
        print("|---|---|")
        print(f"| Python | {result['python']} |")
        print(
            f"| Clean payload | {result['clean_payload_mean_us']} µs mean, "
            f"{result['clean_payload_p95_us']} µs p95 |"
        )
        print(
            f"| Attack payload | {result['attack_payload_mean_us']} µs mean, "
            f"{result['attack_payload_p95_us']} µs p95 |"
        )
        print(f"| Clean throughput | {result['clean_throughput_per_sec']:,} payloads/s |")
        print(
            f"| Telemetry false positives | {result['fuzz_false_positive_rate']:.1%} "
            f"over {fuzz_samples:,} samples |"
        )
        print(f"| Fuzz wall time | {result['fuzz_elapsed_s']} s |")
        return 0

    for key, value in result.items():
        print(f"{key:>28}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
