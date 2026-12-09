"""Zero-dependency stdlib Telegram notifier with retries, non-raising error logs, and healthchecks."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Callable
from urllib import request as urlrequest

from ._detect import Verdict
from .audit import AuditRecord
from .guard import PrivacyGuard

#: ``block`` discards a violating message; ``redact`` ships the masked copy.
ON_VIOLATION_MODES = ("block", "redact")


def _default_post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, str]:
    req = urlrequest.Request(url, data=body, headers=headers, method="POST")
    with urlrequest.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="replace")


def _append_log(log_path: Path | None, line: str) -> None:
    if log_path is None:
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {line}\n")
    except OSError:
        pass


class TelegramNotifier:
    """Fail-safe one-way Telegram sender gated by `PrivacyGuard`."""

    def __init__(
        self,
        *,
        bot_token: str | None = None,
        chat_id: str | None = None,
        guard: PrivacyGuard | None = None,
        error_log: str | Path | None = None,
        max_retries: int = 3,
        timeout: float = 10.0,
        backoff_base: float = 1.0,
        on_violation: str = "block",
        audit_sink: Callable[[AuditRecord], None] | None = None,
        http_post: Callable[[str, bytes, dict[str, str], float], tuple[int, str]] = _default_post,
    ) -> None:
        self.bot_token = (bot_token if bot_token is not None else os.getenv("TG_BOT_TOKEN", "")).strip()
        self.chat_id = (chat_id if chat_id is not None else os.getenv("TG_CHAT_ID", "")).strip()
        self.guard = guard or PrivacyGuard()
        self.error_log = Path(error_log) if error_log else None
        self.max_retries = max(1, int(max_retries))
        self.timeout = float(timeout)
        self.backoff_base = float(backoff_base)
        if on_violation not in ON_VIOLATION_MODES:
            raise ValueError(f"on_violation must be one of {ON_VIOLATION_MODES!r}")
        self.on_violation = on_violation
        self.audit_sink = audit_sink
        self._http_post = http_post

    def _record(self, report, payload: str) -> None:
        record = AuditRecord.from_scan(
            report.verdict, report.reason(), report.top_vector(), payload
        )
        if self.audit_sink is not None:
            self.audit_sink(record)
        # Audit lines carry the verdict, the rule, the attack vector and a
        # hash of the payload -- never the payload itself.
        prefix = "PRIVACY_BLOCK" if report.verdict == Verdict.BLOCK.value else "PRIVACY_MASK"
        _append_log(self.error_log, f"{prefix} {record.to_line()}")

    def send(self, text: str, *, title: str | None = None, dry_run: bool = False) -> bool:
        """Validate payload against `PrivacyGuard`, then send with exponential backoff.

        Never raises: a notification failure must not take down the batch job
        that produced it, and neither must a privacy rejection.
        """
        payload = f"{title}\n{text}" if title else text
        report = self.guard.evaluate(payload)

        if not report.ok:
            self._record(report, payload)
            if self.on_violation == "redact":
                payload = report.redacted
            else:
                return False

        if dry_run:
            return True

        if not self.bot_token or not self.chat_id:
            _append_log(self.error_log, "CONFIG_MISSING: TG_BOT_TOKEN or TG_CHAT_ID not set")
            return False

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        body = json.dumps({
            "chat_id": self.chat_id,
            "text": payload[:4000],
            "disable_web_page_preview": True,
        }).encode("utf-8")
        headers = {"Content-Type": "application/json"}

        last_err = ""
        for attempt in range(1, self.max_retries + 1):
            try:
                status, resp_text = self._http_post(url, body, headers, self.timeout)
                if status == 200:
                    parsed = json.loads(resp_text)
                    if parsed.get("ok"):
                        return True
                    last_err = f"TG ok=False: {resp_text[:160]}"
                else:
                    last_err = f"HTTP {status}: {resp_text[:160]}"
            except Exception as exc:  # noqa: BLE001
                last_err = f"{type(exc).__name__}: {exc}"
            if attempt < self.max_retries and self.backoff_base > 0:
                time.sleep(self.backoff_base * (2 ** (attempt - 1)))

        _append_log(self.error_log, f"SEND_FAILED after {self.max_retries} attempts: {last_err}")
        return False


def ping_healthcheck(
    base_url: str | None,
    *,
    stage: str = "success",  # "start" | "success" | "fail"
    summary: str = "",
    timeout: float = 5.0,
    dry_run: bool = False,
    http_post: Callable[[str, bytes, dict[str, str], float], tuple[int, str]] = _default_post,
) -> bool:
    """Send a 3-stage dead-man's switch ping (`/start`, root success, or `/fail`). Never raises."""
    url = (base_url or os.getenv("HC_PING_URL", "")).strip().rstrip("/")
    if not url:
        return False
    if stage == "start":
        target = f"{url}/start"
    elif stage == "fail":
        target = f"{url}/fail"
    else:
        target = url
    if dry_run:
        return True
    try:
        status, _ = http_post(target, summary.encode("utf-8"), {"Content-Type": "text/plain; charset=utf-8"}, timeout)
        return 200 <= status < 300
    except Exception:  # noqa: BLE001
        return False
