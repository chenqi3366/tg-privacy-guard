"""The funnel: normalise -> decode -> allow-list -> entropy/signatures -> structure.

``PrivacyGuard`` is the only stateful object in the package. It does not send
anything; it answers one question -- may this string leave the host? -- and
optionally hands back a redacted copy that may.

Verdicts
--------
``ALLOW``  nothing matched; ship the payload untouched.
``MASK``   legitimate but identifying (share counts, ``/home/<user>``); the
           exact figures should not travel.
``BLOCK``  a credential, an account number or a money magnitude; do not ship.

``assert_safe`` fails closed on *both* ``MASK`` and ``BLOCK``, so the safe
thing happens by default. Callers that would rather send a redacted message
should use :meth:`PrivacyGuard.redact`.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable, Iterable, Sequence
import unicodedata

from ._decode import collapse_whitespace, decode_variants
from ._detect import GuardConfig, Hit, SpanIndex, Verdict, build_immunity, scan_layer
from ._normalize import normalize
from .audit import AuditRecord


class SensitiveDataLeakError(ValueError):
    """Raised when an outbound payload violates a privacy red-line rule."""


@dataclass(frozen=True)
class Violation:
    """One red-line match, always reported in masked form."""

    rule: str
    masked_match: str
    verdict: str = Verdict.BLOCK.value
    vector: str = ""
    start: int = -1
    end: int = -1
    layer: str = "normalized"

    def describe(self) -> str:
        return f"{self.verdict}:{self.rule}[{self.vector or '-'}] ({self.masked_match})"


@dataclass(frozen=True)
class Report:
    """Result of one full funnel pass."""

    verdict: str
    violations: tuple[Violation, ...]
    redacted: str
    layers: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.verdict == Verdict.ALLOW.value

    @property
    def blocked(self) -> bool:
        return self.verdict == Verdict.BLOCK.value

    def reason(self) -> str:
        """Highest-severity rule name, for audit lines."""
        if not self.violations:
            return "clean"
        return sorted(
            self.violations,
            key=lambda item: (item.verdict != Verdict.BLOCK.value, item.rule),
        )[0].rule

    def top_vector(self) -> str:
        if not self.violations:
            return "-"
        ordered = sorted(
            self.violations,
            key=lambda item: (item.verdict != Verdict.BLOCK.value, item.vector or "V?"),
        )
        return ordered[0].vector or "-"


#: v0.1.0 regex table. Superseded by the structured detectors, kept because it
#: is importable public API and remains a reasonable starting point if you want
#: to reuse those exact patterns in your own rule set.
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
        re.compile(r"(?<!\d)\d{9,}(?!\d)"),
    ),
    (
        "CURRENCY_AMOUNT",
        re.compile(
            r"(?:[$\u20ac\u00a3\u00a5\uffe5]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:USD|EUR|GBP|CNY|RMB)\b)",
            re.IGNORECASE,
        ),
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


def _mask(value: str) -> str:
    """Replace every non-space character; keeps the shape, drops the content."""
    return re.sub(r"\S", "*", value)


def _merge(spans: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def _bypass_vector(original: str) -> str | None:
    """Name the normalisation bypass when a match needed normalisation to appear."""
    for char in original:
        if unicodedata.category(char) == "Cf":
            return "V8"
    for char in original:
        if char.isascii():
            continue
        if char.isdigit() or unicodedata.normalize("NFKC", char) != char:
            return "V1"
    return None


#: Derived layers are bypass stories in their own right: a secret visible only
#: after deleting whitespace was line-wrapped (V9); one visible only after
#: unescaping was escape-obfuscated (V7); one visible only after decoding was
#: an encoded token (V4).
def _layer_vector(layer: str) -> str | None:
    if layer == "collapsed":
        return "V9"
    if "unicode-escape" in layer or "json" in layer:
        return "V7"
    for encoding in ("base64", "base32", "hex", "url"):
        if encoding in layer:
            return "V4"
    return None


class PrivacyGuard:
    """Scans outbound text *before* any network request leaves the host."""

    def __init__(
        self,
        extra_rules: Iterable[tuple[str, re.Pattern[str] | str]] | None = None,
        *,
        bal_min: float = 1000.0,
        share_min: float = 1000.0,
        entropy_threshold: float = 3.5,
        min_token_len: int = 20,
        max_decode_depth: int = 2,
        config: GuardConfig | None = None,
        audit_sink: Callable[[AuditRecord], None] | None = None,
    ) -> None:
        self.config = config or GuardConfig(
            bal_min=bal_min,
            share_min=share_min,
            entropy_threshold=entropy_threshold,
            min_token_len=min_token_len,
            max_decode_depth=max_decode_depth,
        )
        compiled: list[tuple[str, re.Pattern[str]]] = []
        if extra_rules:
            for name, pattern in extra_rules:
                compiled.append(
                    (str(name), pattern if isinstance(pattern, re.Pattern) else re.compile(pattern))
                )
        self.extra_rules: tuple[tuple[str, re.Pattern[str]], ...] = tuple(compiled)
        self.audit_sink = audit_sink

    # -- introspection -----------------------------------------------------

    @property
    def rules(self) -> tuple[tuple[str, re.Pattern[str]], ...]:
        """Deprecated: the v0.1.0 regex table plus any user-supplied rules."""
        return DEFAULT_RULES + self.extra_rules

    # -- the funnel --------------------------------------------------------

    def evaluate(self, text: str) -> Report:
        """Run all five stages and return a :class:`Report`."""
        payload = text or ""
        normalized = normalize(payload)
        immune = build_immunity(normalized.text)

        hits: list[Hit] = scan_layer(
            normalized.text, immune, self.config, layer="normalized", authoritative=True
        )
        layers: list[str] = ["normalized"]

        collapsed = collapse_whitespace(normalized.text)
        if collapsed and collapsed != normalized.text:
            hits.extend(
                scan_layer(
                    collapsed,
                    SpanIndex(()),
                    self.config,
                    layer="collapsed",
                    authoritative=False,
                    entropy=False,
                )
            )
            layers.append("collapsed")

        for name, variant in decode_variants(normalized.text, self.config.max_decode_depth):
            hits.extend(
                scan_layer(
                    variant, SpanIndex(()), self.config, layer=name, authoritative=False
                )
            )
            layers.append(name)

        for name, pattern in self.extra_rules:
            for match in pattern.finditer(normalized.text):
                hits.append(
                    Hit(
                        Verdict.BLOCK,
                        name,
                        "custom",
                        match.start(),
                        match.end(),
                        normalized.text[match.start() : match.end()],
                        "normalized",
                    )
                )

        violations: list[Violation] = []
        seen: set[tuple[str, str]] = set()
        mask_spans: list[tuple[int, int]] = []

        for hit in hits:
            mappable = hit.layer == "normalized" or hit.layer.endswith("/confusable")
            vector = hit.vector
            if mappable and hit.start >= 0 and hit.end > hit.start:
                start, end = normalized.map_span(hit.start, hit.end)
                original_slice = payload[start:end]
                if original_slice != normalized.text[hit.start : hit.end]:
                    vector = _bypass_vector(original_slice) or vector
            else:
                start, end = -1, -1
                vector = _layer_vector(hit.layer) or vector

            # The same secret is visible on the normalised layer, on the
            # whitespace-collapsed layer and possibly inside a decoded blob.
            # Report it once, under the rule that found it first.
            key = (hit.rule, _mask(hit.excerpt))
            if key in seen:
                continue
            seen.add(key)

            violations.append(
                Violation(
                    rule=hit.rule,
                    masked_match=_mask(hit.excerpt),
                    verdict=hit.verdict.value,
                    vector=vector,
                    start=start,
                    end=end,
                    layer=hit.layer,
                )
            )
            if start >= 0 and hit.verdict in (Verdict.BLOCK, Verdict.MASK):
                mask_spans.append((start, end))

        if any(violation.verdict == Verdict.BLOCK.value for violation in violations):
            verdict = Verdict.BLOCK.value
        elif any(violation.verdict == Verdict.MASK.value for violation in violations):
            verdict = Verdict.MASK.value
        else:
            verdict = Verdict.ALLOW.value

        redacted = payload
        for start, end in reversed(_merge(mask_spans)):
            redacted = redacted[:start] + _mask(redacted[start:end]) + redacted[end:]

        violations.sort(key=lambda item: item.start if item.start >= 0 else 10**9)
        return Report(verdict, tuple(violations), redacted, tuple(layers))

    # -- convenience wrappers ---------------------------------------------

    def scan(self, text: str) -> list[Violation]:
        """Return every violation found, in masked form."""
        return list(self.evaluate(text).violations)

    def redact(self, text: str) -> str:
        """Return a copy of ``text`` with every matched span replaced by ``*``."""
        return self.evaluate(text).redacted

    def assert_safe(self, text: str) -> str:
        """Return ``text`` unchanged if clean; otherwise raise. Fails closed."""
        report = self.evaluate(text)
        if not report.ok:
            if self.audit_sink is not None:
                self.audit_sink(
                    AuditRecord.from_scan(report.verdict, report.reason(), report.top_vector(), text or "")
                )
            detail = "; ".join(violation.describe() for violation in report.violations)
            raise SensitiveDataLeakError(
                f"Blocked outbound message due to privacy violation(s): {detail}"
            )
        return text

    def check_many(self, messages: Sequence[str]) -> bool:
        """True when every message is clean."""
        return all(self.evaluate(message).ok for message in messages)
