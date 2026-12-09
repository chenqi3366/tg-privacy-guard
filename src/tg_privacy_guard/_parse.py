"""Numeric literal parsing.

The v0.1.0 guard decided "is this a balance?" by counting *digits*. That is
trivially defeated by a thousands separator, a scientific exponent, a hex
literal or a scale suffix. Everything here exists so the guard can ask
"how big is this number?" instead (blueprint vectors V2, V3, V11).
"""
from __future__ import annotations

import re
from typing import Optional

SCALE_MULTIPLIERS: dict[str, float] = {
    "k": 1e3,
    "K": 1e3,
    "m": 1e6,
    "M": 1e6,
    "b": 1e9,
    "B": 1e9,
    "\u4e07": 1e4,  # 万
    "\u842c": 1e4,  # 萬
    "\u4ebf": 1e8,  # 亿
    "\u5104": 1e8,  # 億
}

#: One numeric literal plus an optional scale suffix glued to its right.
#:
#: The alternatives are ordered so that ``0x...`` wins over the decimal form,
#: otherwise ``0x12D687`` would be read as the number ``0``.
NUM_TOKEN_RE = re.compile(
    r"(?P<num>0[xX][0-9A-Fa-f]+"
    r"|\d[\d,_.\u0027]*(?:[eE][+-]?\d+)?"
    r"|\.\d+(?:[eE][+-]?\d+)?)"
    r"(?P<suf>[kKmMbB\u4e07\u842c\u4ebf\u5104])?"
)

_HEX_PREFIXES = ("0x", "0X")


def parse_magnitude(raw: str) -> tuple[Optional[float], bool]:
    """Return ``(magnitude, parsed)`` for one numeric literal.

    Handles hex (``0x12D687``), scientific (``1.23e6``), underscore grouping
    (``1_234_567``), Anglo grouping (``1,234,567.89``) and Continental grouping
    (``1.234.567,89``). Returns ``(None, False)`` when the literal is not a
    number, so callers never have to guess.
    """
    if not raw:
        return None, False

    text = raw.strip()
    if not text:
        return None, False

    if text.lower().startswith(_HEX_PREFIXES):
        try:
            return float(int(text, 16)), True
        except ValueError:
            return None, False

    text = text.replace("_", "").replace("'", "")

    try:
        # Scientific notation, and the common single-separator case.
        if "e" in text.lower():
            return abs(float(text)), True
    except ValueError:
        return None, False

    has_comma = "," in text
    dot_count = text.count(".")

    if has_comma and dot_count:
        # Whichever separator appears last is the decimal point.
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif has_comma:
        parts = text.split(",")
        if len(parts) > 1 and all(len(p) == 3 for p in parts[1:]) and parts[0]:
            text = "".join(parts)
        else:
            text = text.replace(",", ".")
    elif dot_count > 1:
        parts = text.split(".")
        if all(len(p) == 3 for p in parts[1:]):
            text = "".join(parts)
        else:
            text = parts[0] + "." + "".join(parts[1:-1]) + parts[-1]

    try:
        return abs(float(text)), True
    except ValueError:
        return None, False


def apply_scale(magnitude: float, suffix: Optional[str]) -> float:
    """Multiply ``magnitude`` by the scale suffix (``M``/``万``/``亿``...)."""
    if not suffix:
        return magnitude
    return magnitude * SCALE_MULTIPLIERS.get(suffix, 1.0)
