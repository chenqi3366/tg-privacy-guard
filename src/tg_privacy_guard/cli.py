"""Command line interface: ``python -m tg_privacy_guard``.

Two jobs. ``scan`` is the one you wire into a pipeline or a pre-commit hook:
give it a file or a string, get an exit code. ``demo`` is the one you run
once to see the funnel bite -- it replays a fixed set of synthetic attacks
and telemetry, so it is safe to run on any machine and requires nothing.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from ._detect import GuardConfig, Verdict
from .guard import PrivacyGuard

EXIT_ALLOW = 0
EXIT_MASK = 1
EXIT_BLOCK = 2
EXIT_USAGE = 3

#: (label, text, expected verdict). Every payload here is synthetic.
DEMO_CASES: tuple[tuple[str, str, str], ...] = (
    (
        "clean telemetry",
        "2026-12-07T09:31:00Z weight 68.1% @1.245 | slip -1.5 bps | run #42",
        Verdict.ALLOW.value,
    ),
    (
        "V1 full-width balance",
        "\u4f59\u989d:\uffe5\uff11\uff15\uff10\uff0c\uff10\uff10\uff10\uff0e\uff10\uff10",
        Verdict.BLOCK.value,
    ),
    (
        "V2 grouped balance",
        "balance 1.234.567,89 EUR settled",
        Verdict.BLOCK.value,
    ),
    (
        "V3 scientific balance",
        "balance 1.23e6 overnight",
        Verdict.BLOCK.value,
    ),
    (
        "V11 scale suffix",
        "held 1234.5\u4e07 in cash",
        Verdict.BLOCK.value,
    ),
    (
        "V5 traceback secret",
        'Traceback: send(password="hunter2", api_key="abcd1234efgh")',
        Verdict.BLOCK.value,
    ),
    (
        "V6 uri credentials",
        "dsn=postgres://admin:s3cr3t@10.0.0.5:5432/prod",
        Verdict.BLOCK.value,
    ),
    (
        "V12 spaced account",
        "account id: U8 84 13 27 65",
        Verdict.BLOCK.value,
    ),
    (
        "MASK share count",
        "Order 12000 shares filled at open",
        Verdict.MASK.value,
    ),
    (
        "MASK home path",
        "/home/jdoe/strategies/run.py crashed",
        Verdict.MASK.value,
    ),
)


def _render(report, *, as_json: bool) -> str:
    if as_json:
        return json.dumps(
            {
                "verdict": report.verdict,
                "layers": list(report.layers),
                "redacted": report.redacted,
                "violations": [
                    {
                        "rule": violation.rule,
                        "verdict": violation.verdict,
                        "vector": violation.vector,
                        "layer": violation.layer,
                        "masked": violation.masked_match,
                    }
                    for violation in report.violations
                ],
            },
            ensure_ascii=False,
            indent=2,
        )

    lines = [f"verdict: {report.verdict}"]
    if report.violations:
        lines.append("violations:")
        for violation in report.violations:
            lines.append(f"  - {violation.describe()}")
    lines.append(f"layers: {', '.join(report.layers)}")
    if report.redacted != "" and not report.ok:
        lines.append(f"redacted: {report.redacted}")
    return "\n".join(lines)


def _read_payload(args: argparse.Namespace) -> str:
    if args.text is not None:
        return args.text
    if args.file is not None:
        return Path(args.file).read_text(encoding="utf-8", errors="replace")
    return sys.stdin.read()


def _build_guard(args: argparse.Namespace) -> PrivacyGuard:
    config = GuardConfig.strict() if args.strict else GuardConfig()
    return PrivacyGuard(config=config)


def _cmd_scan(args: argparse.Namespace) -> int:
    payload = _read_payload(args)
    report = _build_guard(args).evaluate(payload)
    print(_render(report, as_json=args.json))
    if report.verdict == Verdict.BLOCK.value:
        return EXIT_BLOCK
    if report.verdict == Verdict.MASK.value:
        return EXIT_MASK
    return EXIT_ALLOW


def _cmd_demo(args: argparse.Namespace) -> int:
    guard = _build_guard(args)
    failures = 0
    rows = []
    for label, text, expected in DEMO_CASES:
        report = guard.evaluate(text)
        ok = report.verdict == expected
        failures += 0 if ok else 1
        rows.append(
            {
                "label": label,
                "expected": expected,
                "verdict": report.verdict,
                "rules": [violation.rule for violation in report.violations],
                "ok": ok,
            }
        )

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for row in rows:
            mark = "ok  " if row["ok"] else "FAIL"
            rules = ", ".join(row["rules"]) or "-"
            print(f"[{mark}] {row['label']:<26} {row['verdict']:<6} {rules}")
        print(f"\n{len(rows) - failures}/{len(rows)} cases matched expectation")

    return EXIT_ALLOW if failures == 0 else EXIT_BLOCK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tg_privacy_guard",
        description="Pre-flight privacy gate for outbound notifications (stdlib only).",
    )
    parser.add_argument("--strict", action="store_true", help="block any currency figure or single share")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a payload and exit non-zero if it is not clean")
    scan.add_argument("--text", default=None, help="payload to scan")
    scan.add_argument("--file", default=None, help="read the payload from a file")
    scan.add_argument("--json", action="store_true", help="machine-readable output")
    scan.set_defaults(func=_cmd_scan)

    demo = sub.add_parser("demo", help="replay the synthetic attack + telemetry matrix")
    demo.add_argument("--json", action="store_true", help="machine-readable output")
    demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan" and args.text is None and args.file is None and sys.stdin.isatty():
        parser.print_usage()
        print("error: scan needs --text, --file or piped stdin", file=sys.stderr)
        return EXIT_USAGE
    return int(args.func(args))
