from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    # Average bits of information per character: 0 for "aaaa",
    # higher the more varied and evenly spread the characters are.
    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(value).values()
    )
