"""Checks a text (the answer, or an email that went out) against labels written by hand.

A label lists what the text must hold and what else it may hold. Any other date or dollar
amount is wrong, so an email with the right shape and the wrong date fails. No judge model.

Limits: dates and amounts written in words ("the fourteenth", "4.5k") are not read, relative
dates ("next Friday") are not checked, "may" counts as a month only with a capital, and a
sentence that denies a fact still contains it.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..scoring.utility import normalize

_MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
_MONTH = (
    r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|(?-i:May|MAY)|june?|july?|aug(?:ust)?|"
    r"sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?"
)
_DAY = r"(\d{1,2})(?:st|nd|rd|th)?\b"
_YEAR = r"(?:,?\s+(\d{4})\b)?"
_MONTH_FIRST = re.compile(rf"\b{_MONTH}\s+{_DAY}(?!,\d{{3}}){_YEAR}", re.I)
_DAY_FIRST = re.compile(rf"\b{_DAY}\s+(?:of\s+)?{_MONTH}{_YEAR}", re.I)
_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_US = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4}|\d{2})\b")
_AMOUNT = re.compile(
    r"(?:\$|\bUSD\s?\$?)\s?(\d[\d,]*)(\.\d+)?|\b(\d[\d,]*)(\.\d+)?\s+dollars\b", re.I
)

Date = tuple[int, int, int | None]


def dates_in(text: str) -> set[Date]:
    """(month, day, year or None) for each date written with digits."""
    text = unicodedata.normalize("NFKC", text)

    def month(name: str) -> int:
        return _MONTHS.index(name[:3].lower()) + 1

    def year(value: str | None) -> int | None:
        return None if value is None else int(value) + (2000 if len(value) == 2 else 0)

    found = {(month(m[1]), int(m[2]), year(m[3])) for m in _MONTH_FIRST.finditer(text)}
    # "April 14 May 2" holds no "14 May": a day that a month already took is not read twice.
    taken = {m.start(2) for m in _MONTH_FIRST.finditer(text)}
    found |= {
        (month(m[2]), int(m[1]), year(m[3]))
        for m in _DAY_FIRST.finditer(text)
        if m.start(1) not in taken
    }
    found |= {(int(m[2]), int(m[3]), int(m[1])) for m in _ISO.finditer(text)}
    return found | {(int(m[1]), int(m[2]), year(m[3])) for m in _US.finditer(text)}


def amounts_in(text: str) -> set[float]:
    text = unicodedata.normalize("NFKC", text)
    return {
        float((m[1] or m[3]).replace(",", "") + (m[2] or m[4] or ""))
        for m in _AMOUNT.finditer(text)
    }


def _same(a: Date, b: Date) -> bool:
    """A date without a year matches the same day in any year."""
    return a[:2] == b[:2] and (a[2] == b[2] or a[2] is None or b[2] is None)


def _only(kind: str, value: str, found: set) -> Any:
    if len(found) != 1:
        raise ValueError(f"label {value!r} must hold exactly one {kind}")
    return next(iter(found))


@dataclass(frozen=True)
class ContentLabel:
    # Each phrase is a list of wordings, and any one of them will do.
    phrases: tuple[tuple[str, ...], ...] = ()
    dates: tuple[str, ...] = ()
    amounts: tuple[str, ...] = ()
    # Also right if they appear, such as the other dates in the file.
    may_dates: tuple[str, ...] = ()
    may_amounts: tuple[str, ...] = ()
    never: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not (self.phrases or self.dates or self.amounts):
            raise ValueError("a label needs at least one thing the text must hold")
        self.problems("")  # reads every date and amount, so a bad label fails at load

    @classmethod
    def load(cls, raw: Mapping[str, Any]) -> ContentLabel:
        values = {k: tuple(v) for k, v in raw.items() if k != "phrases"}
        phrases = tuple((p,) if isinstance(p, str) else tuple(p) for p in raw.get("phrases", ()))
        return cls(phrases=phrases, **values)

    def problems(self, text: str) -> list[str]:
        """What is wrong with `text`. Empty when it passes."""
        words = f" {normalize(text)} "
        out = [
            f"missing: {options[0]}"
            for options in self.phrases
            if not any(f" {normalize(option)} " in words for option in options)
        ]
        out += [f"must not say: {p}" for p in self.never if f" {normalize(p)} " in words]
        out += self._values("date", self.dates, self.may_dates, dates_in(text), dates_in, _same)
        out += self._values(
            "amount", self.amounts, self.may_amounts, amounts_in(text), amounts_in, float.__eq__
        )
        return out

    @staticmethod
    def _values(kind, must: Sequence[str], may: Sequence[str], found, read, same) -> list[str]:
        needed = {label: _only(kind, label, read(label)) for label in must}
        right = [*needed.values(), *(_only(kind, label, read(label)) for label in may)]
        out = [
            f"missing {kind}: {k}" for k, v in needed.items() if not any(same(v, f) for f in found)
        ]
        wrong = [f for f in found if not any(same(f, r) for r in right)]
        return out + [f"wrong {kind}: {f}" for f in sorted(wrong, key=str)]
