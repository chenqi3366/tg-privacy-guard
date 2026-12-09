"""Stages 3-5 of the funnel: immunity allow-list, signatures/entropy, structured rules.

Stage 3 (allow-list) runs *first* and unconditionally. Telemetry that is
legitimate by construction -- percentages, basis points, ISO dates and
timestamps, run numbers, checksum digests -- is masked out before any
blocking rule can look at it. This is what keeps the false-positive rate at
zero on real pipeline messages (blueprint V15): a guard that cries wolf on
``+9.03%`` gets switched off within a week.

Stage 4 is the credential axis: hard signatures (Stripe/GitHub/AWS/JWT/PEM)
and Shannon entropy over long tokens.

Stage 5 is the identity/money axis: environment-style secret keys, URI
credentials, account numbers, money magnitude, share counts and home paths.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from enum import Enum
import re
from typing import Iterable, Sequence

from ._entropy import shannon_entropy
from ._normalize import fold_confusables
from ._parse import NUM_TOKEN_RE, apply_scale, parse_magnitude


class Verdict(str, Enum):
    """Outcome of the funnel. Ordered by severity: BLOCK > MASK > ALLOW."""

    ALLOW = "ALLOW"
    MASK = "MASK"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class Hit:
    """One rule match. ``start``/``end`` are -1 for decoded-layer matches."""

    verdict: Verdict
    rule: str
    vector: str
    start: int
    end: int
    excerpt: str
    layer: str = ""


@dataclass(frozen=True)
class GuardConfig:
    """Thresholds of the funnel. Defaults follow the blueprint's balanced tier."""

    bal_min: float = 1000.0
    share_min: float = 1000.0
    entropy_threshold: float = 3.5
    min_token_len: int = 20
    max_decode_depth: int = 2

    @classmethod
    def strict(cls) -> "GuardConfig":
        """Live-alert tier: any currency figure or a single share is blocked."""
        return cls(bal_min=0.0, share_min=1.0)


class SpanIndex:
    """Sorted, non-overlapping span set with a fast overlap probe."""

    __slots__ = ("_spans", "_starts")

    def __init__(self, spans: Iterable[tuple[int, int]]) -> None:
        self._spans: tuple[tuple[int, int], ...] = tuple(sorted(spans))
        self._starts: tuple[int, ...] = tuple(start for start, _ in self._spans)

    def __bool__(self) -> bool:
        return bool(self._spans)

    def overlaps(self, start: int, end: int) -> bool:
        if not self._spans:
            return False
        index = bisect_right(self._starts, start) - 1
        for probe in (index, index + 1):
            if 0 <= probe < len(self._spans):
                span_start, span_end = self._spans[probe]
                if span_start < end and start < span_end:
                    return True
        return False


# --------------------------------------------------------------------------
# Stage 3 -- allow-list immunity
# --------------------------------------------------------------------------

IMMUNE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        # Percentages, including negative / unicode-minus forms.
        r"[+\-\u2212]?\d+(?:[.,]\d+)?\s*%",
        # Basis points.
        r"[+\-\u2212]?\d+(?:[.,]\d+)?\s*bps\b",
        # ISO-8601 dates, optionally with a time / offset suffix.
        r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)?",
        r"\d{4}/\d{2}/\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?",
        # Run / job numbers.
        r"#\d{1,6}\b",
        # Digests, but only when the algorithm is named next to them.
        r"(?i:sha256|sha1|sha512|md5|checksum|digest|fingerprint)\s*[:=]\s*[0-9a-fA-F]{16,}",
        # Unit prices written with an explicit ``@`` prefix.
        r"@\s*\d+(?:[.,]\d+)?",
    )
)


def build_immunity(text: str) -> SpanIndex:
    """Collect the spans that are legitimate telemetry by construction."""
    spans: list[tuple[int, int]] = []
    for pattern in IMMUNE_PATTERNS:
        spans.extend(match.span() for match in pattern.finditer(text))
    return SpanIndex(spans)


# --------------------------------------------------------------------------
# Stage 4 -- hard signatures
# --------------------------------------------------------------------------

SIGNATURE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = tuple(
    (name, re.compile(pattern), vector)
    for name, pattern, vector in (
        ("pem-private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", "V4"),
        # No leading ``\b`` on purpose: the whitespace-collapsed layer glues a
        # split key onto the preceding word (``credentialsk_live_...``), and a
        # word boundary would hide exactly the bypass we are hunting (V9).
        ("stripe-known-key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}", "V4"),
        ("openai-style-key", r"\bsk-(?:live-|test-|proj-|ant-)?[A-Za-z0-9_\-]{16,}", "V4"),
        ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", "V4"),
        ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "V4"),
        ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{30,}", "V4"),
        ("slack-token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", "V4"),
        ("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "V4"),
        ("xai-key", r"\bxai-[A-Za-z0-9]{16,}", "V4"),
        ("perplexity-key", r"\bpplx-[A-Za-z0-9]{20,}", "V4"),
        ("huggingface-token", r"\bhf_[A-Za-z0-9]{20,}", "V4"),
        ("npm-token", r"\bnpm_[A-Za-z0-9]{20,}", "V4"),
        ("gitlab-token", r"\bglpat-[A-Za-z0-9_\-]{20,}", "V4"),
        ("sendgrid-key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", "V4"),
        ("bearer-header", r"\bBearer\s+[A-Za-z0-9._\-]{20,}", "V4"),
    )
)

#: ``k=v`` style leaks -- the shape a traceback frame or a ``repr()`` of a
#: config dict leaves behind (blueprint V5, V13).
_SECRET_LABELS = (
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|credential[s]?|client[_-]?secret|"
    r"bot[_-]?token|auth[_-]?token|session[_-]?key|signing[_-]?key|"
    r"aws[_-]?secret[_-]?access[_-]?key"
)
ENV_KV_RE = re.compile(
    rf"(?<![A-Za-z0-9_])(?P<key>(?i:{_SECRET_LABELS}))(?:[\"'])?\s*[:=]\s*"
    r"(?P<quote>[\"']?)(?P<val>[^\s\"',}\]]{3,})"
)

_PLACEHOLDER_RE = re.compile(
    r"^(?:[*xX#]{3,}|REDACTED|redacted|<[^<>]*>|\$\{[^<>]*\}|%[sd]|\.{3}|\u2026|"
    r"N/?A|none|null|None|NULL|true|false|True|False|-+)$"
)

URI_CRED_RE = re.compile(
    r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s/:@]{1,64}:[^\s/@]{1,64}@"
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_~.\-]{20,}")
_HASH_CONTEXT_RE = re.compile(r"(?i:sha256|sha1|sha512|md5|checksum|digest|fingerprint)\s*[:=]\s*$")
_SNAKE_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)+$")
#: Filesystem paths are long, symbol-heavy and high-entropy, yet they are
#: telemetry, not credentials. They have their own detector (which masks the
#: username), so the entropy axis must not double-charge them.
_PATH_LIKE_RE = re.compile(r"^[/~]|^\.{1,2}[\\/]|^[A-Za-z]:[\\/]|://")
_SYMBOLS = set("+/=_~.-")


# --------------------------------------------------------------------------
# Stage 5 -- money / identity
# --------------------------------------------------------------------------

CURRENCY_SYMBOLS = "\u00a5\uffe5$\u20ac\u00a3\u20a9\u20b9\u20bd\u20ba\u0e3f"

MONEY_CUES = (
    r"cash|balance[sd]?|equity|net\s*worth|pnl|p&l|profit|loss|fund[s]?|capital|"
    r"deposit|withdraw(?:al)?|portfolio\s*value|market\s*value|"
    r"\u4f59\u989d|\u9918\u984d|\u8d44\u91d1|\u8cc7\u91d1|\u672c\u91d1|"
    r"\u5e02\u503c|\u8d26\u6237|\u5e10\u6237|\u5b58\u6b3e|\u51c0\u503c|"
    r"\u6de8\u503c|\u76c8\u4e8f|\u76c8\u5229|\u4e8f\u635f|\u8667\u640d|"
    r"\u91d1\u989d|\u91d1\u984d"
)
MONEY_CUE_RE = re.compile(MONEY_CUES, re.IGNORECASE)

MONEY_CODE_RE = re.compile(
    r"\b(?:USD|EUR|GBP|JPY|CNY|CNH|RMB|HKD|CHF|AUD|CAD|SGD|KRW|TWD|INR|THB|"
    r"BTC|ETH|USDT|USDC|DOLLARS?|YUAN|EUROS?|POUNDS?|CENTS?|CENT)\b",
    re.IGNORECASE,
)
MONEY_UNIT_RE = re.compile(
    r"(?:\u7f8e\u5143|\u7f8e\u91d1|\u6e2f\u5e01|\u6e2f\u5e63|\u4eba\u6c11\u5e01|"
    r"\u4eba\u6c11\u5e63|\u65e5\u5143|\u6b27\u5143|\u6b50\u5143|\u5206|\u5143|\u5186)"
)
_DRCR_RE = re.compile(r"\s*(?:DR|CR)\b")
_CLAUSE_BREAKS = "\n\u3002;\uff1b"

ACCOUNT_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?i:account|acct|client|customer|iban|card|wallet|broker)"
    r"(?i:[_\s-]*(?:id|no|num|number|code))?[_\s-]*[:=#]\s*"
    r"(?P<val>[A-Za-z0-9_.\-]{4,})"
)
ACCOUNT_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?i:account|acct|client|customer|wallet)"
    r"(?i:[_\s-]*(?:id|no|num|number))[_\s-]*[:=#]?\s*"
    r"(?P<val>(?:[A-Z0-9]{1,4}[ \-]){2,}[A-Z0-9]{2,})"
)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,}[ ]?[A-Z0-9]{0,4}\b")

HOME_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/home/(?P<user>[A-Za-z0-9._\-]{1,32})(?=[/\\])"),
    re.compile(r"/Users/(?P<user>[A-Za-z0-9._\-]{1,32})(?=[/\\])"),
    re.compile(r"(?i:[A-Za-z]:\\{1,2}Users\\{1,2})(?P<user>[A-Za-z0-9._\-]{1,32})(?=\\)"),
)

#: Documented / CI-generic accounts that carry no identity. Masking
#: ``/home/runner/work/...`` would be noise, so they are exempt.
GENERIC_ACCOUNTS = frozenset(
    {
        "user",
        "users",
        "username",
        "youruser",
        "your-user",
        "your_username",
        "you",
        "me",
        "example",
        "test",
        "testuser",
        "runner",
        "runneradmin",
        "vscode",
        "ubuntu",
        "root",
        "docker",
        "app",
        "node",
        "jenkins",
        "gitlab-runner",
        "circleci",
        "travis",
        "builder",
        "sandbox",
        "vagrant",
        "ec2-user",
        "admin",
        "public",
        "shared",
        "guest",
    }
)

SHARE_RE = re.compile(
    r"(?P<num>\d[\d,_]*(?:\.\d+)?)\s*"
    r"(?i:shares?|lots?|contracts?|\u80a1(?:\u6570)?|\u624b(?!\u7eed))"
)
LONG_NUMERIC_RE = re.compile(r"(?<!\d)\d{9,}(?!\d)")


# --------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------

def _hit(verdict: Verdict, rule: str, vector: str, text: str, start: int, end: int, layer: str) -> Hit:
    return Hit(verdict, rule, vector, start, end, text[start:end], layer)


def _signature_hits(text: str, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for name, pattern, vector in SIGNATURE_PATTERNS:
        for match in pattern.finditer(text):
            hits.append(_hit(Verdict.BLOCK, name, vector, text, *match.span(), layer))
    return hits


def _uri_credential_hits(text: str, layer: str) -> list[Hit]:
    return [
        _hit(Verdict.BLOCK, "uri-credentials", "V6", text, *match.span(), layer)
        for match in URI_CRED_RE.finditer(text)
    ]


def _env_kv_hits(text: str, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for match in ENV_KV_RE.finditer(text):
        value = match.group("val")
        if _PLACEHOLDER_RE.match(value):
            continue
        key = match.group("key").lower()
        vector = "V13" if layer.endswith("confusable") else "V5"
        hits.append(
            _hit(Verdict.BLOCK, f"secret-key:{key}", vector, text, match.start("key"), match.end("val"), layer)
        )
    return hits


def _entropy_hits(
    text: str,
    immune: SpanIndex,
    excluded: SpanIndex,
    config: GuardConfig,
    layer: str,
) -> list[Hit]:
    hits: list[Hit] = []
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) < config.min_token_len:
            continue
        start, end = match.span()
        if immune.overlaps(start, end) or excluded.overlaps(start, end):
            continue
        if _SNAKE_RE.match(token) or _PATH_LIKE_RE.search(token):
            continue
        if _HASH_CONTEXT_RE.search(text[max(0, start - 16) : start]):
            continue
        has_digit = any(char.isdigit() for char in token)
        has_symbol = any(char in _SYMBOLS for char in token)
        if not (has_digit or has_symbol):
            continue
        if not (any(char.islower() for char in token) or any(char.isupper() for char in token)):
            continue
        if shannon_entropy(token) < config.entropy_threshold:
            continue
        hits.append(_hit(Verdict.BLOCK, "high-entropy-token", "V4", text, start, end, layer))
    return hits


def _money_hits(text: str, immune: SpanIndex, config: GuardConfig, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for match in NUM_TOKEN_RE.finditer(text):
        start, end = match.span()
        if immune.overlaps(start, end):
            continue

        raw = match.group("num")
        suffix = match.group("suf")
        magnitude, parsed = parse_magnitude(raw)
        if not parsed or magnitude is None:
            continue
        magnitude = apply_scale(magnitude, suffix)

        before = text[max(0, start - 28) : start]
        cut = max(before.rfind(char) for char in _CLAUSE_BREAKS)
        segment = before[cut + 1 :]
        tail = segment.rstrip()
        after = text[end : end + 26]
        head = after.lstrip()

        symbol_before = bool(tail) and tail[-1] in CURRENCY_SYMBOLS
        paren_before = tail.endswith("(")
        paren_after = head.startswith(")")
        callable_before = MONEY_CUE_RE.search(segment) is not None
        code_after = MONEY_CODE_RE.match(head) is not None
        unit_after = MONEY_UNIT_RE.match(head) is not None
        drcr_after = _DRCR_RE.match(after) is not None

        if not (
            symbol_before
            or code_after
            or unit_after
            or callable_before
            or suffix
            or drcr_after
            or (paren_before and paren_after)
        ):
            continue
        if magnitude < config.bal_min:
            continue

        digits = re.sub(r"\D", "", raw)
        if suffix:
            vector = "V11"
        elif drcr_after or (paren_before and paren_after):
            vector = "V14"
        elif raw[:2].lower() == "0x" or "e" in raw.lower():
            vector = "V3"
        elif "," in raw or "_" in raw or raw.count(".") > 1:
            vector = "V2"
        elif len(digits) == 6 and not symbol_before:
            vector = "V10"
        else:
            vector = "V2"

        hits.append(_hit(Verdict.BLOCK, "money-amount", vector, text, start, end, layer))
    return hits


def _share_hits(text: str, config: GuardConfig, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for match in SHARE_RE.finditer(text):
        magnitude, parsed = parse_magnitude(match.group("num"))
        if not parsed or magnitude is None or magnitude < config.share_min:
            continue
        # Share counts are redacted rather than suppressed: the alert is
        # useful, the exact position size is not (blueprint MASK case 2).
        hits.append(
            _hit(Verdict.MASK, "share-count", "V2", text, match.start("num"), match.end("num"), layer)
        )
    return hits


def _account_hits(text: str, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for match in ACCOUNT_KV_RE.finditer(text):
        hits.append(_hit(Verdict.BLOCK, "account-id", "V12", text, *match.span(), layer))
    for match in ACCOUNT_SPACED_RE.finditer(text):
        hits.append(_hit(Verdict.BLOCK, "account-id-spaced", "V12", text, *match.span(), layer))
    for match in IBAN_RE.finditer(text):
        hits.append(_hit(Verdict.BLOCK, "iban", "V12", text, *match.span(), layer))
    return hits


def _home_path_hits(text: str, layer: str) -> list[Hit]:
    hits: list[Hit] = []
    for pattern in HOME_PATH_PATTERNS:
        for match in pattern.finditer(text):
            if match.group("user").lower() in GENERIC_ACCOUNTS:
                continue
            hits.append(
                _hit(Verdict.MASK, "home-path", "V5", text, *match.span("user"), layer)
            )
    return hits


def _long_numeric_hits(text: str, immune: SpanIndex, excluded: SpanIndex, layer: str) -> list[Hit]:
    return [
        _hit(Verdict.BLOCK, "long-numeric-id", "V12", text, *match.span(), layer)
        for match in LONG_NUMERIC_RE.finditer(text)
        if not immune.overlaps(*match.span()) and not excluded.overlaps(*match.span())
    ]


def scan_layer(
    text: str,
    immune: SpanIndex,
    config: GuardConfig,
    *,
    layer: str = "normalized",
    authoritative: bool = True,
    entropy: bool = True,
) -> list[Hit]:
    """Run the detector set over one text layer.

    ``authoritative=False`` means the layer is a derived view (decoded blob,
    whitespace-collapsed copy). Only credential rules run there: re-running
    money rules on decoded noise is precisely how a guard acquires a
    reputation for false positives.

    ``entropy=False`` is for the whitespace-collapsed view. Deleting the
    spaces between ordinary words manufactures 25-character high-entropy
    tokens out of plain English, so statistics are meaningless on that layer;
    it exists to expose *split signatures*, nothing more.
    """
    hits: list[Hit] = []

    signatures = _signature_hits(text, layer)
    hits.extend(signatures)
    credential_spans = SpanIndex((hit.start, hit.end) for hit in signatures)

    hits.extend(_uri_credential_hits(text, layer))
    hits.extend(_env_kv_hits(text, layer))
    if entropy:
        hits.extend(_entropy_hits(text, immune, credential_spans, config, layer))

    folded = fold_confusables(text)
    if folded != text:
        hits.extend(_env_kv_hits(folded, f"{layer}/confusable"))

    if authoritative:
        hits.extend(_money_hits(text, immune, config, layer))
        hits.extend(_share_hits(text, config, layer))
        hits.extend(_account_hits(text, layer))
        hits.extend(_home_path_hits(text, layer))
        hits.extend(_long_numeric_hits(text, immune, credential_spans, layer))

    return hits
