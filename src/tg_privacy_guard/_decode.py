"""Stage 2 of the funnel: bounded decode fan-out.

Blueprint V4 / V7 / V9. An attacker does not need to write ``sk_live_...`` in
plain text -- percent-encoding, ``\\uXXXX`` escapes, JSON string escapes,
Base64, Base32, hex and line-wrapping all round-trip through whatever chat
client is at the other end.

Decoding is deliberately bounded (``depth=2``, at most
:data:`MAX_VARIANTS` variants, at most :data:`MAX_CANDIDATES` tokens per
codec) so a hostile payload cannot turn the guard into a quadratic bomb.
Decoded layers are re-scanned with the *credential* rules only -- money rules
are not re-run on decoded text, because that is where false positives live.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Callable, Iterable
from urllib.parse import unquote

MAX_VARIANTS = 24
MAX_CANDIDATES = 4
MIN_PRINTABLE_RATIO = 0.90

_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ESC_RE = re.compile(r"\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\x[0-9A-Fa-f]{2}")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_B32_RE = re.compile(r"(?<![A-Za-z2-7])[A-Z2-7]{20,}={0,6}(?![A-Z2-7=])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")

#: Markers that make a decoded blob worth rescanning. Random base64 of a PNG
#: decodes to noise; these markers mean it decoded to *something*.
_INTERESTING = re.compile(
    r"[A-Za-z]{3,}|[:=][^\s]{4,}|-----BEGIN|password|token|secret|key",
    re.IGNORECASE,
)


def collapse_whitespace(text: str) -> str:
    """Delete every whitespace run, exposing secrets split across lines (V9)."""
    return re.sub(r"\s+", "", text)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for char in text if char.isprintable() or char in "\n\t")
    return good / len(text)


def _acceptable(candidate: str) -> bool:
    return (
        len(candidate.strip()) >= 4
        and _printable_ratio(candidate) >= MIN_PRINTABLE_RATIO
        and _INTERESTING.search(candidate) is not None
    )


def _unescape(text: str) -> Iterable[tuple[str, str]]:
    if _ESC_RE.search(text) is None:
        return ()

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        try:
            codepoint = int(token[2:], 16)
        except ValueError:
            return token
        try:
            return chr(codepoint)
        except (ValueError, OverflowError):
            return token

    decoded = _ESC_RE.sub(replace, text)
    if decoded == text:
        return ()
    return (("unicode-escape", decoded),)


def _url(text: str) -> Iterable[tuple[str, str]]:
    if _PCT_RE.search(text) is None:
        return ()
    decoded = unquote(text)
    if decoded == text:
        return ()
    return (("url", decoded),)


def _json(text: str) -> Iterable[tuple[str, str]]:
    stripped = text.strip()
    if not (stripped.startswith("{") or stripped.startswith("[")):
        return ()
    try:
        payload = json.loads(stripped)
    except (ValueError, RecursionError):
        return ()

    chunks: list[str] = []

    def walk(node: object, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, (dict, list, tuple)):
                    walk(value, depth + 1)
                else:
                    # Keep the ``key=value`` shape: the secret-key detector
                    # anchors on the separator, and JSON quotes were the only
                    # thing hiding it.
                    chunks.append(f"{key}={value}")
        elif isinstance(node, (list, tuple)):
            for value in node:
                walk(value, depth + 1)
        else:
            chunks.append(str(node))

    walk(payload)
    flattened = " ".join(chunk for chunk in chunks if chunk)
    if not flattened or flattened == text:
        return ()
    return (("json", flattened),)


def _decode_candidates(
    text: str,
    pattern: re.Pattern[str],
    decoder: Callable[[str], bytes],
    layer: str,
    pad: Callable[[str], str],
) -> Iterable[tuple[str, str]]:
    seen = 0
    out: list[tuple[str, str]] = []
    for match in pattern.finditer(text):
        if seen >= MAX_CANDIDATES:
            break
        token = match.group(0)
        try:
            raw = decoder(pad(token))
        except (binascii.Error, ValueError, TypeError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _acceptable(decoded):
            continue
        seen += 1
        out.append((layer, decoded))
    return out


def _pad_b64(token: str) -> str:
    return token + "=" * (-len(token) % 4)


def _pad_b32(token: str) -> str:
    return token + "=" * (-len(token) % 8)


def _pad_hex(token: str) -> str:
    return token[2:] if token[:2].lower() == "0x" else token


def _base64(text: str) -> Iterable[tuple[str, str]]:
    return _decode_candidates(text, _B64_RE, base64.b64decode, "base64", _pad_b64)


def _base32(text: str) -> Iterable[tuple[str, str]]:
    return _decode_candidates(text, _B32_RE, base64.b32decode, "base32", _pad_b32)


def _hex(text: str) -> Iterable[tuple[str, str]]:
    return _decode_candidates(text, _HEX_RE, binascii.unhexlify, "hex", _pad_hex)


_LAYERS: tuple[tuple[str, Callable[[str], Iterable[tuple[str, str]]]], ...] = (
    ("url", _url),
    ("unicode-escape", _unescape),
    ("json", _json),
    ("base64", _base64),
    ("base32", _base32),
    ("hex", _hex),
)


def decode_variants(text: str, depth: int = 2) -> list[tuple[str, str]]:
    """Return ``(layer_name, decoded_text)`` variants, breadth-first, bounded."""
    if depth <= 0 or not text:
        return []

    pending: list[tuple[str, str, int]] = [("", text, depth)]
    variants: list[tuple[str, str]] = []
    visited: set[str] = {text}

    while pending and len(variants) < MAX_VARIANTS:
        prefix, current, remaining = pending.pop(0)
        for layer_name, decoder in _LAYERS:
            for child_layer, decoded in decoder(current):
                if decoded in visited:
                    continue
                visited.add(decoded)
                label = f"{prefix}+{child_layer}" if prefix else child_layer
                variants.append((label, decoded))
                if len(variants) >= MAX_VARIANTS:
                    return variants
                if remaining > 1:
                    pending.append((label, decoded, remaining - 1))

    return variants
