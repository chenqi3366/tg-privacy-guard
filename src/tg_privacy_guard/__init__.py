"""Privacy-first Telegram notifier & dead-man's switch (pure Python stdlib)."""
from __future__ import annotations

from .guard import DEFAULT_RULES, PrivacyGuard, SensitiveDataLeakError, Violation
from .notifier import TelegramNotifier, ping_healthcheck

__all__ = [
    "DEFAULT_RULES",
    "PrivacyGuard",
    "SensitiveDataLeakError",
    "TelegramNotifier",
    "Violation",
    "ping_healthcheck",
]
__version__ = "0.1.0"
