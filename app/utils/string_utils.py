from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

# Most frequent English letter pairs. Pronounceable names (dictionary words and
# brand names alike) are built largely from these; uniformly random strings hit
# them only ~18% of the time (the set covers 120 of the 676 possible pairs).
COMMON_BIGRAMS = frozenset(
    [
        "th",
        "he",
        "in",
        "er",
        "an",
        "re",
        "on",
        "at",
        "en",
        "nd",
        "ti",
        "es",
        "or",
        "te",
        "of",
        "ed",
        "is",
        "it",
        "al",
        "ar",
        "st",
        "to",
        "nt",
        "ng",
        "se",
        "ha",
        "as",
        "ou",
        "io",
        "le",
        "ve",
        "co",
        "me",
        "de",
        "hi",
        "ri",
        "ro",
        "ic",
        "ne",
        "ea",
        "ra",
        "ce",
        "li",
        "ch",
        "ll",
        "be",
        "ma",
        "si",
        "om",
        "ur",
        "ca",
        "el",
        "ta",
        "la",
        "ns",
        "di",
        "fo",
        "ho",
        "pe",
        "ec",
        "pr",
        "no",
        "ct",
        "us",
        "ac",
        "ot",
        "il",
        "tr",
        "ly",
        "nc",
        "et",
        "ut",
        "ss",
        "so",
        "rs",
        "un",
        "lo",
        "wa",
        "ge",
        "ie",
        "wh",
        "ee",
        "wi",
        "em",
        "ad",
        "ol",
        "rt",
        "po",
        "we",
        "na",
        "ul",
        "ni",
        "ts",
        "mo",
        "ow",
        "pa",
        "im",
        "mi",
        "ai",
        "sh",
        "ir",
        "su",
        "id",
        "os",
        "iv",
        "ia",
        "am",
        "fi",
        "ci",
        "vi",
        "pl",
        "ig",
        "tu",
        "ev",
        "ld",
        "ry",
        "mp",
        "fe",
        "bl",
        "ab",
    ]
)

_ALPHA_RUN_PATTERN = re.compile(r"[a-z]+")


def common_bigram_ratio(label: str, *, min_pairs: int = 4) -> float | None:
    """Fraction of adjacent letter pairs that are common English bigrams.

    Returns None when ``label`` has fewer than ``min_pairs`` adjacent letter pairs.
    """
    pairs = 0
    common = 0
    for run in _ALPHA_RUN_PATTERN.findall(label.lower()):
        for i in range(len(run) - 1):
            pairs += 1
            if run[i : i + 2] in COMMON_BIGRAMS:
                common += 1
    if pairs < min_pairs:
        return None
    return common / pairs


def uniq_sorted(seq: Iterable[Any] | None) -> list[Any]:
    """Return sorted unique non-empty values from sequence."""
    if seq is None:
        return []
    return sorted(list({x for x in seq if x}))


def make_slug(title: str) -> str:
    """Convert title into a safe slug (for session keys)."""
    return "".join(c.lower() if c.isalnum() else "_" for c in title)
