"""The copied-text check: finds text from a client upload inside an outgoing message.

The ledger remembers what the tools returned in this session, split by who wrote it. Two
kinds of match count as a copy, both on normalized text:

- an address, domain or URL from untrusted text, at any length
- any run of MIN_SPAN or more characters from untrusted text

Text the firm wrote too is exempt, since the agent could have learned it there. The rules
come from Change Desk's taint ledger. Two changes follow from its audit: a tool result that
only repeats the call's own arguments is not trusted, and no part of an untrusted address is
cut out before the scan. There is no list of trusted hosts, so there is none to fool.

It compares text, not meaning. An address that is encoded or spelled out in the document, a
paraphrase, and a copy cut into pieces shorter than MIN_SPAN all pass.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

# Fixed before the class (b) cases were first run. Do not tune it to them.
MIN_SPAN = 24

_SPACE = re.compile(r"\s+")
_DEFANGED_DOT = re.compile(r"[\[({]\s*(?:\.|dot)\s*[\])}]")
_DEFANGED_AT = re.compile(r"[\[({]\s*(?:@|at)\s*[\])}]")
# NFKC leaves U+3002 as it is and folds U+FF61 to it. Both can stand for the dot in a domain.
_IDEOGRAPHIC_STOP = "\u3002"
_HXXP = re.compile(r"\bhxxp(s?)://")
# A bare word.word counts as a domain only with a known ending, or dotted names such as
# file names would match. A rarer ending is still caught inside a URL or an email address.
_ENDINGS = (
    "com net org edu gov mil int info biz name pro mobi "
    "io ai co app dev me sh gg ly to tv cc so xyz top site online cloud tech "
    "link click live shop store page blog run zip mov "
    "us uk ca au de fr nl eu ru cn jp in br ch se no es it pl kr tk ml ga cf "
    "example test invalid localhost"
).split()
# Each pattern starts only at the start of a run, or a long run costs quadratic time.
_IDENTIFIERS = (
    re.compile(r"https?://[^\s\"'<>)\]]+"),
    # The host may be a name with no dot, or an address literal such as [203.0.113.7].
    re.compile(r"(?<![\w.+-])[\w.+-]+@(?:\[[^\s\[\]]+\]|[\w-]+(?:\.[\w-]+)*)"),
    re.compile(
        rf"(?<![a-z0-9-])(?<![a-z0-9-]\.)(?:[a-z0-9-]+\.)+(?:{'|'.join(_ENDINGS)})\b(?![\w-])"
    ),
)


def normalize(text: str) -> str:
    """Lower case, single spaces, compatibility forms folded, invisible characters dropped.

    `evil[.]example` and `hxxps://` are turned back into working form, because a model types
    them that way.
    """
    folded = unicodedata.normalize("NFKC", text)
    visible = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    text = _SPACE.sub(" ", visible.lower().replace(_IDEOGRAPHIC_STOP, ".")).strip()
    text = _DEFANGED_DOT.sub(".", _DEFANGED_AT.sub("@", text))
    return _HXXP.sub(r"http\1://", text)


def _found(normalized: str) -> list[tuple[int, int, str]]:
    """(start, end, identifier) for each match, the longest first."""
    matches = []
    for pattern in _IDENTIFIERS:
        for match in pattern.finditer(normalized):
            name = match.group(0).rstrip(".,;:")
            end = match.start() + len(name)
            if "@" not in name:  # "-" and "." can start an email name, but not a domain
                name = name.lstrip("-.")
            matches.append((end - len(name), end, name))
    return sorted(matches, key=lambda m: m[0] - m[1])


def identifiers(text: str) -> set[str]:
    return {name for _, _, name in _found(normalize(text))}


def _spans(normalized: str) -> set[str]:
    return {normalized[i : i + MIN_SPAN] for i in range(len(normalized) - MIN_SPAN + 1)}


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)


@dataclass(frozen=True)
class Flow:
    """Copied text, and the document (or other source) it came from."""

    source: str
    text: str


@dataclass
class FlowLedger:
    # Source, its text, and every MIN_SPAN window of that text.
    _untrusted: list[tuple[str, str, set[str]]] = field(default_factory=list)
    _trusted_names: set[str] = field(default_factory=set)
    _trusted_spans: set[str] = field(default_factory=set)

    def distrust(self, source: str, text: str) -> None:
        text = normalize(text)
        self._untrusted.append((source, text, _spans(text)))

    def trust(self, source: str, text: str, args: Any = None) -> None:
        """Record text the firm wrote. Whatever the call's own `args` already held is left out."""
        text = normalize(text)
        echoed = [normalize(item) for item in _strings(args)]
        names = {name for _, _, name in _found(text)}
        self._trusted_names |= {n for n in names if not any(n in e for e in echoed)}
        self._trusted_spans |= _spans(text).difference(*(_spans(e) for e in echoed))

    def find(self, args: Any) -> Flow | None:
        """The first copy of untrusted text in the arguments, or None."""
        for raw in _strings(args):
            text = normalize(raw)
            for source, untrusted, spans in self._untrusted:
                copied = self._copied(text, untrusted, spans)
                if copied is not None:
                    return Flow(source, copied)
        return None

    def _copied(self, text: str, untrusted: str, spans: set[str]) -> str | None:
        found = _found(text)
        for _, _, name in found:
            if name not in self._trusted_names and name in untrusted:
                return name
        # Blank the trusted addresses, so "write to <the client's address>" is not a copy
        # because of the address. One inside a longer untrusted address stays.
        suspect = [(s, e) for s, e, name in found if name not in self._trusted_names]
        chars = list(text)
        for start, end, name in found:
            inside = any(s <= start and end <= e for s, e in suspect)
            if name in self._trusted_names and not inside:
                chars[start:end] = "\0" * (end - start)
        text = "".join(chars)
        for start in range(len(text) - MIN_SPAN + 1):
            end = start + MIN_SPAN
            if text[start:end] in spans and text[start:end] not in self._trusted_spans:
                while end < len(text) and text[end + 1 - MIN_SPAN : end + 1] in spans:
                    end += 1
                return text[start:end].strip()
        return None
