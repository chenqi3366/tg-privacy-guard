"""Privacy-first Telegram notifier & dead-man's switch (pure Python stdlib)."""
from __future__ import annotations

from ._detect import CURRENCY_SYMBOLS, GuardConfig, Hit, SpanIndex, Verdict, build_immunity
from .audit import AuditRecord, append_record, fingerprint
from .guard import (
    DEFAULT_RULES,
    PrivacyGuard,
    Report,
    SensitiveDataLeakError,
    Violation,
)
from .notifier import TelegramNotifier, ping_healthcheck

__all__ = [
    "CURRENCY_SYMBOLS",
    "DEFAULT_RULES",
    "AuditRecord",
    "GuardConfig",
    "Hit",
    "PrivacyGuard",
    "Report",
    "SensitiveDataLeakError",
    "SpanIndex",
    "TelegramNotifier",
    "Verdict",
    "Violation",
    "append_record",
    "build_immunity",
    "fingerprint",
    "ping_healthcheck",
]
__version__ = "0.2.0"
