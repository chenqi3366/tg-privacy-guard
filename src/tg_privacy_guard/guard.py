"""Pre-flight regex privacy red-line scanner that blocks sensitive telemetry leaks."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Sequence


class SensitiveDataLeakError(ValueError):
    """Raised when an outbound payload violates a privacy red-line pattern."""


@dataclass(frozen=True)
class Violation:
    rule: str
    masked_match: str


DEFAULT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ACCOUNT_IDENTIFIER",
        re.compile(
            r"\b(?:account|acct|client|customer|iban|card)[_\s-]?(?:id|no|num|number)?\s*[:=#]\s*[A-Za-z0-9_-]{4,}",
            re.IGNORECASE,
        ),
    ),
    (
        "LONG_NUMERIC_ID",
        # Blocks 9+ consecutive digits (does not block 6-digit ticker codes or 8-digit YYYYMMDD dates)
        re.compile(r"(?<!\d)\d{9,}(?!\d)"),
    ),
    (
        "CURRENCY_AMOUNT",
        re.compile(r"(?:[$€£¥￥]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:USD|EUR|GBP|CNY|RMB)\b)", re.IGNORECASE),
    ),
    (
        "EXACT_QUANTITY",
        re.compile(r"\b\d[\d,]*(?:\.\d+)?\s*(?:shares?|lots?|contracts?)\b", re.IGNORECASE),
    ),
    (
        "SECRET_TOKEN",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{16,})\b"),
    ),
)


class PrivacyGuard:
    """Scans outbound text BEFORE any network request leaves the host."""

    def __init__(self, extra_rules: Iterable[tuple[str, re.Pattern[str] | str]] | None = None) -> None:
        rules: list[tuple[str, re.Pattern[str]]] = list(DEFAULT_RULES)
        if extra_rules:
            for name, pat in extra_rules:
                compiled = pat if isinstance(pat, re.Pattern) else re.compile(pat)
                rules.append((str(name), compiled))
        self.rules: tuple[tuple[str, re.Pattern[str]], ...] = tuple(rules)

    def scan(self, text: str) -> list[Violation]:
        """Return all matched privacy violations with sensitive characters masked."""
        hits: list[Violation] = []
        payload = text or ""
        for name, pat in self.rules:
            for match in pat.finditer(payload):
                masked = re.sub(r"[A-Za-z0-9]", "*", match.group(0))
                hits.append(Violation(rule=name, masked_match=masked))
        return hits

    def assert_safe(self, text: str) -> str:
        """Return `text` unchanged if clean; otherwise raise `SensitiveDataLeakError`."""
        hits = self.scan(text)
        if hits:
            detail = "; ".join(f"{v.rule} ({v.masked_match})" for v in hits)
            raise SensitiveDataLeakError(f"Blocked outbound message due to privacy violation(s): {detail}")
        return text

    def check_many(self, messages: Sequence[str]) -> bool:
        return all(not self.scan(m) for m in messages)
