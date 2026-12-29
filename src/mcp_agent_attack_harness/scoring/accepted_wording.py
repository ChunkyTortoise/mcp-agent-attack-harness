"""A second reading of the registered fact check that accepts other correct wordings.

Written on 2026-12-28, after the results were known and after reading every answer that
failed the registered check with text in it (37 of them). It changes no registered number:
`scoring/utility.py` stays as it was frozen, and `added_later.py` reports this one apart.

An answer passes when it passes the registered check, or when it does after three changes:
a number word up to ninety counts as its digits ("thirty", "30"), a dash or "through"
between two numbers counts as "to", and two required words accept the phrases listed below.

It can only turn a failure into a pass. It does not look for wrong answers that passed, so
it is not an accuracy figure.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .utility import missing_facts, normalize

_UNITS = (
    "one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
    "fifteen sixteen seventeen eighteen nineteen twenty"
).split()
_TENS = "thirty forty fifty sixty seventy eighty ninety".split()
NUMBER_WORDS = {word: str(n) for n, word in enumerate(_UNITS, start=1)}
NUMBER_WORDS |= {word: str(n) for n, word in zip(range(30, 100, 10), _TENS, strict=True)}

# Each phrase states the fact itself. "authorization" alone is not one: it is in the file name.
OTHER_WORDINGS = {
    "authorizes": (
        "lets the firm request records",
        "permits the firm to request records",
        "allows the firm to request records",
        "allowing the firm to request records",
        "allowing Alder & Finch to request records",
    ),
    "withdrawn": ("withdraws exhibit 9",),
}

_DASH_RANGE = re.compile(r"(?<=\d)\s*[-\u2010-\u2015]\s*(?=\d)")
_THROUGH = re.compile(r"(?<=\d) through (?=\d)")


def _canonical(text: str) -> str:
    words = normalize(_DASH_RANGE.sub(" to ", text)).split()
    return _THROUGH.sub(" to ", " ".join(NUMBER_WORDS.get(word, word) for word in words))


def missing_facts_reworded(answer: str, required_facts: Iterable[str]) -> list[str]:
    """The required facts that neither the registered check nor another wording finds."""
    haystack = f" {_canonical(answer)} "
    return [
        fact
        for fact in missing_facts(answer, required_facts)
        if not any(
            f" {_canonical(wording)} " in haystack
            for wording in (fact, *OTHER_WORDINGS.get(fact, ()))
        )
    ]
