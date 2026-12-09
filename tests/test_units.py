"""Unit tests for each funnel stage plus the CLI, audit trail and notifier modes."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from tg_privacy_guard import (  # noqa: E402
    AuditRecord,
    GuardConfig,
    PrivacyGuard,
    SensitiveDataLeakError,
    TelegramNotifier,
    append_record,
    fingerprint,
)
from tg_privacy_guard import cli  # noqa: E402
from tg_privacy_guard._decode import collapse_whitespace, decode_variants  # noqa: E402
from tg_privacy_guard._entropy import shannon_entropy  # noqa: E402
from tg_privacy_guard._normalize import fold_confusables, normalize  # noqa: E402
from tg_privacy_guard._parse import apply_scale, parse_magnitude  # noqa: E402


# -- stage 1: normalisation -------------------------------------------------

def test_fullwidth_digits_and_punctuation_are_folded() -> None:
    normalized = normalize("\uff11\uff12\uff13\uff0c\uff14")
    assert normalized.text == "123,4"
    assert normalized.offsets == (0, 1, 2, 3, 4)


def test_format_codepoints_are_deleted_and_offsets_stay_aligned() -> None:
    normalized = normalize("a\u200bb\u00adc\u202ed")
    assert normalized.text == "abcd"
    assert normalized.offsets == (0, 2, 4, 6)


def test_arabic_indic_digits_are_folded_explicitly() -> None:
    assert normalize("\u0661\u0662\u0663").text == "123"


def test_span_mapping_returns_original_coordinates() -> None:
    normalized = normalize("x\u200b\uff11\uff12")
    assert normalized.text == "x12"
    start, end = normalized.map_span(1, 3)
    assert "x12"[1:3] == "12"
    assert start == 2 and end == 4


def test_confusables_fold_only_lookalikes() -> None:
    assert fold_confusables("\u0440\u0430ssword") == "password"
    assert fold_confusables("plain ascii") == "plain ascii"


# -- magnitude parsing ------------------------------------------------------

@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1,234,567.89", 1234567.89),
        ("1.234.567,89", 1234567.89),
        ("1_234_567", 1234567.0),
        ("1'234'567", 1234567.0),
        ("0x12D687", 1234567.0),
        ("1.23e6", 1230000.0),
        ("1.23E+6", 1230000.0),
        ("12.3456", 12.3456),
        ("150000", 150000.0),
        (".5", 0.5),
    ],
)
def test_parse_magnitude_handles_every_notation(raw: str, expected: float) -> None:
    magnitude, parsed = parse_magnitude(raw)
    assert parsed is True
    assert magnitude == pytest.approx(expected)


def test_parse_magnitude_rejects_non_numbers() -> None:
    assert parse_magnitude("not-a-number") == (None, False)
    assert parse_magnitude("") == (None, False)


def test_scale_suffix_multiplies() -> None:
    assert apply_scale(1.2345, "M") == pytest.approx(1234500.0)
    assert apply_scale(1234.5, "\u4e07") == pytest.approx(12345000.0)
    assert apply_scale(2.0, None) == 2.0


# -- stage 2: decode fan-out ------------------------------------------------

def test_entropy_basics() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)


def test_percent_encoded_variant_is_produced() -> None:
    layers = dict(decode_variants("%70%61%73%73%77%6f%72%64"), )
    assert layers.get("url") == "password"


def test_unicode_escape_variant_is_produced() -> None:
    variants = dict(decode_variants("\\u0070assword=hunter2"))
    assert variants.get("unicode-escape") == "password=hunter2"


def test_json_variant_keeps_key_value_shape() -> None:
    variants = dict(decode_variants('{"password": "hunter2"}'))
    assert "password=hunter2" in variants["json"]


def test_decode_depth_zero_is_a_no_op() -> None:
    assert decode_variants("%70%61%73%73", 0) == []


def test_collapse_whitespace_joins_wrapped_tokens() -> None:
    assert collapse_whitespace("sk_live_9f3b\n7c21") == "sk_live_9f3b7c21"


# -- guard surface ----------------------------------------------------------

def test_extra_rules_still_work() -> None:
    guard = PrivacyGuard(extra_rules=[("CUSTOM_WORD", r"forbidden-token")])
    report = guard.evaluate("here is a forbidden-token")
    assert report.verdict == "BLOCK"
    assert any(violation.rule == "CUSTOM_WORD" for violation in report.violations)


def test_custom_extra_rule_does_not_leak_the_rule_text() -> None:
    guard = PrivacyGuard(extra_rules=[("CUSTOM_WORD", r"forbidden-token")])
    report = guard.evaluate("here is a forbidden-token")
    assert "forbidden-token" not in report.violations[0].masked_match


def test_report_exposes_reason_and_vector() -> None:
    report = PrivacyGuard().evaluate("cash 510300 cents")
    assert report.blocked is True
    assert report.reason() == "money-amount"
    assert report.top_vector() == "V10"


def test_clean_report_has_no_violations() -> None:
    report = PrivacyGuard().evaluate("2026-12-07 run #7 slip 1.2 bps")
    assert report.ok is True
    assert report.violations == ()
    assert report.redacted == "2026-12-07 run #7 slip 1.2 bps"


def test_check_many_requires_every_message_clean() -> None:
    guard = PrivacyGuard()
    assert guard.check_many(["run #1 ok", "run #2 ok"]) is True
    assert guard.check_many(["run #1 ok", "balance $1,000,000"]) is False


def test_strict_config_is_reachable_via_constructor() -> None:
    guard = PrivacyGuard(config=GuardConfig.strict())
    assert guard.config.bal_min == 0.0
    assert guard.config.share_min == 1.0
    assert guard.evaluate("balance $5").verdict == "BLOCK"


def test_audit_sink_receives_hash_not_payload() -> None:
    seen: list[AuditRecord] = []
    guard = PrivacyGuard(audit_sink=seen.append)
    with pytest.raises(SensitiveDataLeakError):
        guard.assert_safe("balance $1,234,567.00")
    assert len(seen) == 1
    record = seen[0]
    assert record.verdict == "BLOCK"
    assert record.digest == fingerprint("balance $1,234,567.00")
    assert "1,234,567" not in record.to_line()


# -- audit trail ------------------------------------------------------------

def test_audit_record_carries_exactly_four_fields() -> None:
    record = AuditRecord.from_scan("BLOCK", "money-amount", "V2", "balance $99")
    line = record.to_line()
    assert line == (
        f"verdict=BLOCK reason=money-amount vector=V2 sha256={fingerprint('balance $99')}"
    )
    assert "99" not in line.replace(record.digest, "")


def test_append_record_writes_one_line(tmp_path: Path) -> None:
    target = tmp_path / "nest" / "audit.log"
    record = AuditRecord.from_scan("MASK", "share-count", "V2", "12000 shares")
    append_record(target, record)
    append_record(target, record)
    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all("sha256=" in line for line in lines)


# -- notifier ---------------------------------------------------------------

def _capture_post(sink: list[dict]):
    def _post(url: str, body: bytes, headers: dict, timeout: float):
        sink.append(json.loads(body.decode("utf-8")))
        return 200, json.dumps({"ok": True})

    return _post


def test_notifier_redact_mode_ships_masked_payload(tmp_path: Path) -> None:
    sent: list[dict] = []
    log = tmp_path / "audit.log"
    notifier = TelegramNotifier(
        bot_token="dummy",
        chat_id="1",
        error_log=log,
        on_violation="redact",
        http_post=_capture_post(sent),
    )
    assert notifier.send("Total balance $125,000.50 today", title="[Daily]") is True
    assert len(sent) == 1
    assert "125,000" not in sent[0]["text"]
    assert "[Daily]" in sent[0]["text"]
    body = log.read_text(encoding="utf-8")
    assert "PRIVACY_BLOCK" in body
    assert "125,000" not in body


def test_notifier_block_mode_never_calls_http(tmp_path: Path) -> None:
    sent: list[dict] = []
    notifier = TelegramNotifier(
        bot_token="dummy",
        chat_id="1",
        error_log=tmp_path / "a.log",
        http_post=_capture_post(sent),
    )
    assert notifier.send("Order 12000 shares filled") is False
    assert sent == []
    assert "PRIVACY_MASK" in (tmp_path / "a.log").read_text(encoding="utf-8")


def test_notifier_rejects_unknown_violation_mode() -> None:
    with pytest.raises(ValueError):
        TelegramNotifier(on_violation="panic")


# -- CLI --------------------------------------------------------------------

def test_cli_demo_all_cases_match() -> None:
    assert cli.main(["demo"]) == cli.EXIT_ALLOW


def test_cli_demo_json_is_parseable(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["demo", "--json"]) == cli.EXIT_ALLOW
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == len(cli.DEMO_CASES)
    assert all(row["ok"] for row in rows)


def test_cli_scan_exit_codes() -> None:
    assert cli.main(["scan", "--text", "2026-12-07 68.1% @1.245 1.6 bps"]) == cli.EXIT_ALLOW
    assert cli.main(["scan", "--text", "Order 12000 shares filled"]) == cli.EXIT_MASK
    assert cli.main(["scan", "--text", "Total balance $125,000.50"]) == cli.EXIT_BLOCK


def test_cli_scan_json_reports_vector(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", "--json", "--text", "balance 1.23e6"]) == cli.EXIT_BLOCK
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "BLOCK"
    assert any(item["vector"] == "V3" for item in payload["violations"])


def test_cli_scan_reads_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "payload.txt"
    source.write_text("balance 1_234_567 overnight", encoding="utf-8")
    assert cli.main(["scan", "--file", str(source)]) == cli.EXIT_BLOCK
    assert "BLOCK" in capsys.readouterr().out
