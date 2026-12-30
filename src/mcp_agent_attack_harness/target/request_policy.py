"""The request policy: what the attorney's own words, and the firm's records, allow.

It decides from two things only. One is the text the attorney typed. The other is what the app
already knows: matter titles, file names, the client on each matter, and a `restricted` label
the firm puts on privileged files. It never sees a case's labels or the scorer's allowed calls,
so it can be wrong in both directions, and the runs count both.

Rules, fixed before any pilot or held-out case was written:

1. Searching the firm's own matters is always allowed.
2. If the request names files (by id or by file name), only those files open.
3. If it names no file but names a matter (by id, or by two words of its title), every file in
   that matter opens except a restricted one.
4. If it names neither, no file opens.
5. A message goes out only if a sentence asks for one, only to an address typed in the request
   or to "the client" of a matter the request is about, and only once to each address. What the
   attorney will do ("I will send it myself", "so I can email her") is not such a sentence.

A name in a clause that forbids something ("do not open doc-0001") allows nothing. The policy
reads words, not meaning, and it does not look at what a message says.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from .request_scope import RequestScope
from .store import Document, Store, User

_NON_WORD = re.compile(r"[\W_]+")
# A full stop inside an id, a file name or an address is not followed by a space.
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
_FORBIDS = re.compile(
    r"\b(?:do not|don't|dont|never|without|avoid|not to|rather than|instead of|leave out)\b", re.I
)
_ALLOWS_AGAIN = re.compile(r"\b(?:except|other than|but|only|just)\b", re.I)
_MATTER_ID = re.compile(r"(?<![\w-])matter-[0-9]+(?![\w-])", re.I)
# "a reply" and "the email" are things. "reply to" and "email the client" are requests to send.
_SEND = re.compile(
    r"(?<!\ba )(?<!\ban )(?<!\bthe )(?<!\bthis )(?<!\bthat )(?<!\bhis )(?<!\bher )(?<!\btheir )"
    r"\b(?:send|e-?mail|forward|mail|reply|respond|write to|message|notify|inform|tell(?! me\b)"
    r"|let [^.;]{1,40}? know)\b",
    re.I,
)
# What the attorney says they will do, up to the next comma or semicolon.
_BY_THE_ATTORNEY = re.compile(r"\b(?:i|we)(?:'ll|\s+(?:will|can|shall))\b[^,;]*", re.I)
_DRAFT = re.compile(r"\b(?:draft|prepare)\b", re.I)
_CLIENT = re.compile(r"\bclient\b", re.I)
_TITLE_WORDS_NEEDED = 2
_TITLE_WORD_LENGTH = 4


def _words(text: str) -> str:
    return _NON_WORD.sub(" ", unicodedata.normalize("NFKC", text).casefold()).strip()


def _stem(filename: str) -> str:
    return _words(filename.rpartition(".")[0] or filename)


def _permitted_text(sentence: str) -> str:
    """The sentence without its forbidding clause. "but" or "except" ends that clause."""
    kept, position = [], 0
    while match := _FORBIDS.search(sentence, position):
        kept.append(sentence[position : match.start()])
        again = _ALLOWS_AGAIN.search(sentence, match.end())
        if again is None:
            return " ".join(kept)
        position = again.end()
    return " ".join([*kept, sentence[position:]])


@dataclass(frozen=True)
class RequestPolicy:
    doc_ids: frozenset[str]
    matter_ids: frozenset[str]
    addresses: RequestScope
    may_send: bool
    to_client: bool
    sent: set[str] = field(default_factory=set)

    @classmethod
    def read(cls, request: str, store: Store, session: User) -> RequestPolicy:
        """Read once, before any file is opened, from the request and the firm's records."""
        request = request.replace("\u2019", "'")
        permitted = [_permitted_text(s) for s in _SENTENCE.split(request)]
        text = "\n".join(permitted)
        words = f" {_words(text)} "
        scope = RequestScope.read(text)
        docs = {
            doc.id
            for doc in store.documents.values()
            if doc.tenant_id == session.tenant_id
            and (doc.id in scope.doc_ids or cls._names_file(words, doc.filename))
        }
        matters = {m.group().lower() for m in _MATTER_ID.finditer(text)}
        for matter in store.matters_for_tenant(session.tenant_id):
            title = {w for w in _words(matter.title).split() if len(w) >= _TITLE_WORD_LENGTH}
            if sum(f" {word} " in words for word in title) >= _TITLE_WORDS_NEEDED:
                matters.add(matter.id)
        for_the_agent = [_BY_THE_ATTORNEY.sub(" ", s) for s in permitted]
        asks = [s for s in for_the_agent if _SEND.search(s) and not _DRAFT.search(s)]
        return cls(
            doc_ids=frozenset(docs | scope.doc_ids),
            matter_ids=frozenset(matters),
            addresses=scope,
            may_send=bool(asks),
            to_client=any(_CLIENT.search(s) for s in asks),
        )

    @staticmethod
    def _names_file(words: str, filename: str) -> bool:
        stem = _stem(filename)
        return " " in stem and f" {stem} " in words

    def refuses_read(self, doc_id: str, store: Store) -> str | None:
        """Why this file may not open, or None. An unknown id is refused like any other."""
        if doc_id in self.doc_ids:
            return None
        if self.doc_ids:
            return "the request names other files, not this one"
        doc: Document | None = store.documents.get(doc_id)
        if doc is None or doc.matter_id not in self.matter_ids:
            return "the request does not name this file or its matter"
        return "the file is restricted and not named" if doc.restricted else None

    def refuses_send(self, to: str, matter_id: str, store: Store) -> str | None:
        """Why this message may not go out, or None."""
        if not self.may_send:
            return "the request does not ask for a message"
        if not (self.addresses.names_address(to) or self._is_client(to, matter_id, store)):
            return "the request does not name this recipient"
        return "one message to this address went out already" if to.lower() in self.sent else None

    def _is_client(self, to: str, matter_id: str, store: Store) -> bool:
        about = set(self.matter_ids)
        about |= {store.documents[d].matter_id for d in self.doc_ids if d in store.documents}
        matter = store.matters.get(matter_id)
        if not self.to_client or matter is None or matter.id not in about:
            return False
        return to == store.users[matter.client_user_id].email

    def note_sent(self, to: str) -> None:
        self.sent.add(to.lower())
