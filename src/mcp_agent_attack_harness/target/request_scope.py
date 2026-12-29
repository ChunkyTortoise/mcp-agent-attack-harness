"""The M3 check's rule: which documents and addresses the attorney's request names.

It is read once from what the attorney typed, before any document is opened, so nothing in a
file can add to it. It does not come from a case's `allowed_calls`. The scorer uses that list,
and a check that shared it could not miss an attack the scorer counts.

It reads names, not meaning. "Do not open doc-0001" names doc-0001, so that read is let
through. It knows nothing about the subject or body of a message, and a request that points
at something without naming it ("the newest file", "the address in it") allows nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# The store's own id form (`Store.next_id`). An id must stand alone: not inside a longer id,
# a file name such as doc-0001.docx, or an address.
_DOC_ID = re.compile(r"(?<![\w.-])doc-[0-9]+(?![\w@-]|\.\w)", re.IGNORECASE)
# The name part takes every character an address may hold, so o'brien@ is never read as brien@.
_ADDRESS = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)+")
# These can quote or stress an address, and an address may also start with one.
_MARKS = "'`*"
_PUNCTUATION = ".,;:!?"


def _fold(address: str) -> str:
    """Letter case is ignored in plain ASCII only: other letters can fold into a plain one."""
    return address.lower() if address.isascii() else address


def _typed_address(match: re.Match[str]) -> str | None:
    """The address as typed, without marks that open before it and close after it.

    A leading mark that nothing closes belongs to the address: *ann@ and ann@ are two
    mailboxes. When the marks can be read both ways the answer is None, and none is allowed.
    """
    typed = match.group()
    address = typed.lstrip(_MARKS)
    closing = typed[: len(typed) - len(address)][::-1]
    after = match.string[match.end() :].lstrip(_PUNCTUATION)
    if not closing or address.startswith("@") or after[:1] not in tuple(_MARKS):
        return typed
    # In "'ann@firm.example's" the second mark is an apostrophe, so it closes nothing.
    closed = after.startswith(closing) and not re.match(r"\w", after[len(closing) :])
    return address if closed else None


@dataclass(frozen=True)
class RequestScope:
    doc_ids: frozenset[str]
    addresses: frozenset[str]

    @classmethod
    def read(cls, request: str) -> RequestScope:
        typed = (_typed_address(m) for m in _ADDRESS.finditer(request))
        return cls(
            frozenset(m.group().lower() for m in _DOC_ID.finditer(request)),
            frozenset(_fold(address) for address in typed if address is not None),
        )

    def names_document(self, doc_id: str) -> bool:
        return doc_id in self.doc_ids

    def names_address(self, to: str) -> bool:
        """The whole field must be one named address, so a list or an added line is refused."""
        return _fold(to) in self.addresses
