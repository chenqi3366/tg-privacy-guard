"""Unit tests for tg-privacy-guard."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from tg_privacy_guard import PrivacyGuard, SensitiveDataLeakError, TelegramNotifier, ping_healthcheck


def test_stdlib_only_imports():
    stdlib = set(sys.stdlib_module_names) | {"__future__", "tg_privacy_guard"}
    for py_file in (ROOT / "src" / "tg_privacy_guard").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in stdlib
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    assert node.module.split(".")[0] in stdlib


def test_privacy_guard_blocks_true_positives():
    guard = PrivacyGuard()
    bad_samples = [
        "Account ID: AB123456",
        "Reference 1234567890 confirmed",
        "Total balance $125,000.50",
        "Filled 50,000 USD on open",
        "Order 12,000 shares filled",
        "Leaked key sk-abc1234567890defghijk",
    ]
    for sample in bad_samples:
        with pytest.raises(SensitiveDataLeakError):
            guard.assert_safe(sample)


def test_privacy_guard_allows_clean_telemetry():
    guard = PrivacyGuard()
    safe_msg = (
        "[Pipeline Check] 2026-12-07\n"
        "Target weights: ETF_A 68.1% @1.245 | ETF_B 31.9% @2.203\n"
        "Daily return: +0.42% | Slippage: -1.5 bps | Run #42"
    )
    assert guard.assert_safe(safe_msg) == safe_msg


def test_notifier_blocks_before_http_and_masks_log(tmp_path: Path):
    calls: list[str] = []

    def _fake_post(url: str, body: bytes, headers: dict, timeout: float):
        calls.append(url)
        return 200, json.dumps({"ok": True})

    log_fp = tmp_path / "tg.log"
    notifier = TelegramNotifier(bot_token="dummy", chat_id="12345", error_log=log_fp, http_post=_fake_post)
    ok = notifier.send("Balance $99,999.00 on account_id=SECRET999")
    assert ok is False
    assert calls == []
    log_text = log_fp.read_text(encoding="utf-8")
    assert "PRIVACY_BLOCK" in log_text
    assert "99,999" not in log_text
    assert "SECRET999" not in log_text


def test_notifier_retries_and_succeeds():
    attempts = {"n": 0}

    def _flaky_post(url: str, body: bytes, headers: dict, timeout: float):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise TimeoutError("simulated timeout")
        return 200, json.dumps({"ok": True})

    notifier = TelegramNotifier(
        bot_token="dummy",
        chat_id="12345",
        max_retries=3,
        backoff_base=0.0,
        http_post=_flaky_post,
    )
    assert notifier.send("Status OK: 2026-12-07 | +0.35%") is True
    assert attempts["n"] == 3


def test_healthcheck_three_stages():
    urls: list[str] = []

    def _fake_post(url: str, body: bytes, headers: dict, timeout: float):
        urls.append(url)
        return 200, "OK"

    assert ping_healthcheck("https://hc-ping.example/abc", stage="start", http_post=_fake_post) is True
    assert ping_healthcheck("https://hc-ping.example/abc", stage="success", summary="OK", http_post=_fake_post) is True
    assert ping_healthcheck("https://hc-ping.example/abc", stage="fail", summary="ERR", http_post=_fake_post) is True
    assert urls == [
        "https://hc-ping.example/abc/start",
        "https://hc-ping.example/abc",
        "https://hc-ping.example/abc/fail",
    ]
