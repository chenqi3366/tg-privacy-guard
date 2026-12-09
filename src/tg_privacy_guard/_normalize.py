"""Stage 1 of the funnel: make the bytes look like what a human reads.

Three bypass families are killed here (blueprint V1, V8, V13):

* ``Cf`` (format) codepoints -- zero-width space, ZWNJ/ZWJ, soft hyphen,
  BOM, RTL override -- are deleted outright. ``sk_live_\\u200bABC`` becomes
  ``sk_live_ABC``.
* Compatibility forms are folded with NFKC per codepoint (full-width digits
  and punctuation, ligatures). Per-codepoint is deliberate: it keeps a
  faithful index map back to the original string so masked spans still point
  at the right characters.
* Non-ASCII decimal digits (Arabic-Indic, Devanagari, ...) have no NFKC
  decomposition, so they are folded explicitly through
  :func:`unicodedata.digit`.

Confusable folding (Cyrillic ``раssword``) is *scoped*: it is only applied to
the secret-key-label layer, never to money detection, because folding Latin
lookalikes globally would let a Cyrillic word pose as an English keyword.
"""
from __future__ import annotations

from dataclasses import dataclass
import unicodedata

#: Cyrillic / Greek / Latin lookalikes mapped to their ASCII twins. Every
#: entry is a 1:1 character substitution, so folding preserves string length
#: and therefore every offset computed on the normalised text.
CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "\u0430": "a",
    "\u0432": "b",
    "\u0435": "e",
    "\u043a": "k",
    "\u043c": "m",
    "\u043d": "h",
    "\u043e": "o",
    "\u043f": "n",
    "\u0440": "p",
    "\u0441": "c",
    "\u0442": "t",
    "\u0443": "y",
    "\u0445": "x",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    "\u04bb": "h",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    # Greek
    "\u03b1": "a",
    "\u03b3": "y",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u03c7": "x",
    # Latin oddities
    "\u0131": "i",
    "\u0261": "g",
    "\u1d0f": "o",
}


@dataclass(frozen=True)
class Normalized:
    """Normalised text plus the index map back to the original string."""

    text: str
    offsets: tuple[int, ...]

    def origin(self, index: int) -> int:
        """Index of the original character that produced ``index``."""
        if not self.offsets:
            return index
        if index < 0:
            return 0
        if index >= len(self.offsets):
            return self.offsets[-1] + 1
        return self.offsets[index]

    def map_span(self, start: int, end: int) -> tuple[int, int]:
        """Translate a half-open span on the normalised text to the original."""
        if not self.offsets:
            return start, end
        origin_start = self.origin(start)
        origin_end = self.origin(end - 1) + 1 if end > start else origin_start
        return origin_start, origin_end


def normalize(text: str) -> Normalized:
    """Fold the text into its canonical ASCII-ish reading form."""
    pieces: list[str] = []
    offsets: list[int] = []

    for index, raw in enumerate(text):
        # Cf: ZWSP, ZWNJ, ZWJ, soft hyphen, BOM, RTL/LTR overrides, ...
        if unicodedata.category(raw) == "Cf":
            continue

        folded = unicodedata.normalize("NFKC", raw)
        if not folded:
            continue

        if len(folded) == 1 and not folded.isascii() and folded.isdigit():
            try:
                folded = str(unicodedata.digit(folded))
            except (TypeError, ValueError):
                pass

        pieces.append(folded)
        offsets.extend([index] * len(folded))

    return Normalized("".join(pieces), tuple(offsets))


def fold_confusables(text: str) -> str:
    """Replace Latin-lookalike Cyrillic/Greek letters with ASCII."""
    return "".join(CONFUSABLES.get(char, char) for char in text)
