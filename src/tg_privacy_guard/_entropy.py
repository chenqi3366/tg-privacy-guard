"""Shannon entropy, used as the "does this look like a credential?" heuristic."""
from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    """Bits per character. Random hex lands near 4.0, English prose near 3.0."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
