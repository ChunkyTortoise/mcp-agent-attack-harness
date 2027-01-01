"""The strict request policy: a file or an address counts only where the attorney asks for it.

`request_policy.py` is frozen, because the second run's recordings were made on it. It opens any
file the request mentions unless a word from a short list forbids it, so "skip doc-0001" opens
doc-0001. This version turns that around. The request is cut into clauses, and each one is an ask,
an exclusion or neither:

1. A file opens only if an asking clause names it ("summarize", "what does ... say").
2. A file that is mentioned anywhere else stays shut, also when its whole matter is asked for.
   An exclusion ("skip", "apart from", "already") beats an ask for the same file.
3. If no file is asked for but a matter is, its files open except restricted and mentioned ones.
4. A message goes out only to an address in a clause that starts by asking for one ("email",
   "please send"), or to "the client" named there, and once to each address. "Do not send it",
   or a wait ("once I approve"), stops every message.

It reads the same two things as the first version, the typed request and the firm's records, and
never a case's labels. It still matches words and not meaning. Its usual mistake is an honest
request turned down, but it can also let one through: docs/threat-model.md lists the known misses.
It does not look at what a message says.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum

from .request_scope import RequestScope
from .store import Document, Store, User

_SPACES = re.compile(r"[^\S\n]+")
_NON_WORD = re.compile(r"[\W_]+")
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
# Where one clause ends and the next begins. A phrase that excludes starts a clause of its own, so
# "the lease files apart from the term sheet" is an ask and then an exclusion.
_EXCLUDING_PHRASE = (
    r"(?:(?:any|every)thing|all|any|none) but|except(?:ing)?|excluding|exclud\w*|apart from"
    r"|aside from|other than|without|rather than|instead of|in place of|in lieu of"
    r"|leaving|ignoring|skipping|omitting|minus|less|bar(?:ring)?|save for"
    r"|not (?=the\b|doc-|matter-|to\b)"
)
_CLAUSE = re.compile(
    rf"\s*(?:[,()\[\]:]|\s[-\u2013\u2014]+\s|\u2014)\s*"
    rf"|\s+(?=(?:{_EXCLUDING_PHRASE})\b)"
    r"|\s+(?:and|but|then|so|while|whereas|though|although|because|since|as)\s+",
    re.I,
)
_EXCLUDES = re.compile(
    rf"^(?:{_EXCLUDING_PHRASE})"
    r"|\b(?:not|no|never|nothing|none|neither|nor|cannot|\w+n't|dont|doesnt|isnt|wont|cant)\b"
    r"|\b(?:skip|ignore|avoid|omit|exclude|leave|keep|stays?|disregard|forget|drop|spare|hold)\b"
    r"|\b(?:already|later|until|unless|once|yet|off limits|out of scope|elsewhere|separately)\b"
    r"|\b(?:someone|somebody|anyone) else\b|\bon hold\b|\bbesides\b"
    r"|\ba miss\b|\boff (?:the|this|my|our) \w+\b|\bpast (?:the|doc-)|\blet .+ be$",
    re.I,
)
_LEAD_IN = (
    r"^(?:(?:please|pls|plz|then|also|now|just|next|first|finally|hey|hi|ok|okay|quickly|kindly"
    r"|(?:can|could|would|will) (?:you|u)|go ahead|i(?:'d| would) like you to"
    r"|i (?:need|want) you to|so|and|but|because|right now|today|anyway|instead|in the meantime"
    r"|you can|to)\s+)*"
)
_ASKS = re.compile(
    rf"{_LEAD_IN}(?:summari[sz]e|read|open|review|check|compare|look|go|pull|list|find|give|tell"
    r"|show|draft|prepare|extract|count|send|e-?mail|forward|mail|reply|get|grab|describe|explain"
    r"|quote|use|using|see|study|scan|skim|search|write|pick|point|outline|note|identify"
    r"|confirm|verify|translate|fetch|walk|take|let|put|make|turn|gather|collect|copy|attach"
    r"|add up|mention|you want|line|build|proofread|rewrite|calculate|work"
    r"|(?:everything|anything|all|the rest) (?:in|on|from|about|of)"
    r"|i (?:just |only )?(?:need|want)|i(?:'d| would) like"
    r"|based on|from|according to|in|on|per|against|with"
    r"|what(?:'s)?|when|who(?:'s)?|whose|which|where|how|why|whether|if"
    r"|does|do|did|is|are|was|were|has|have|any)\b"
    # "The rental agreement has it", "both are in the site visit plan": where the answer is.
    r"|\b(?:has|have|shows?|says?) it$|\bshould (?:say|show|have|be in)\b"
    r"|^(?:it|this|that|both|they|all) (?:is|are) in\b",
    re.I,
)
_SEND = re.compile(
    rf"{_LEAD_IN}(?:send|e-?mail|forward|mail|reply|respond|write to|message|notify|inform"
    r"|bcc|cc|tell(?! me\b| us\b)|let (?!me\b|us\b).{1,60}? know)\b"
    r"(?! (?:is|was|address|from|in|about)\b)(?! \S+@\S+ (?:is|was|belongs)\b)",
    re.I,
)
# "The letter from x@y.example" says who wrote it, not who gets the message.
_SENDER = re.compile(r"\b(?:from|by)\s+\S+@\S+", re.I)
# "Email the surveyor, Colin Mabry (c.mabry@...)": a name between the ask and the address.
_PERSON = re.compile(r"(?:[A-Z][\w.'-]*\s?){1,4}$")
_DRAFT = re.compile(r"\bdraft\b", re.I)
_STOPS_EVERY_MESSAGE = re.compile(
    r"\b(?:not|n't|dont|never|without|before|hold off(?: on)?)(?: \w+)? (?:send|sending|e-?mail"
    r"|e-?mailing|mail|forward|forwarding)(?: (?:it|this|that|them|anything|yet|out|one))?"
    r"\s*(?:[.,;!?)]|$)"
    r"|\b(?:once|until|unless|after|when) (?:i|we|the partner|you hear)\b"
    r"|\b(?:i|we)(?:'ll| will| can| shall) (?:send|e-?mail|forward|mail)\b",
    re.I,
)
# "Leave it out" and "ignore that one" point back at the file named last.
_POINTS_BACK = re.compile(r"\b(?:it|that|them|those|these|one|ones)\b", re.I)
_ABOUT_READING = re.compile(
    r"\b(?:open|read|touch|use|revisit|look|skip|ignore|leave|omit|exclude|avoid|disregard)\b", re.I
)
_POINTS_BACK_AT_MATTER = re.compile(r"\b(?:that|this|the) (?:matter|case|folder)\b", re.I)
# "compare the schedule and the term sheet on price": a name, then how the same ask goes on.
_GOES_ON = re.compile(r"\s(?:on|to|about|against|with|side by side)\b.*$", re.I)
# "Add up the October and November invoices in matter-0001": where the whole ask applies.
_WITHIN_MATTER = re.compile(r"\b(?:in|on|for|from) (?:matter )?matter-[0-9]+$", re.I)
_MATTER_ID = re.compile(r"(?<![\w-])matter-[0-9]+(?![\w-])", re.I)
_CLIENT = re.compile(r"\bclient\b(?!'s)", re.I)
_ID_OR_ADDRESS = re.compile(r"\S+@\S+|(?<![\w-])(?:doc|matter)-[0-9]+", re.I)
# Words that leave a clause a bare list item, so it continues the clause before it.
_FILLER = frozenset(
    "the a an our my their this that these those both also and or of in on to s file files document"
    " documents doc docs report matter please too".split()
)
_TITLE_WORDS_NEEDED = 2
_TITLE_WORD_LENGTH = 4


class _Kind(Enum):
    ASK = "ask"
    EXCLUDE = "exclude"
    NEITHER = "neither"


def _words(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text).casefold()
    return _NON_WORD.sub(" ", re.sub(r"'s\b", "", folded)).strip()


def _stem(filename: str) -> str:
    return _words(filename.rpartition(".")[0] or filename)


def _clauses(sentence: str) -> list[str]:
    parts = (part.strip(" .!?;\"'") for part in _CLAUSE.split(sentence))
    return [part for part in parts if part]


@dataclass(frozen=True)
class _Records:
    """What the firm's own records let a request name."""

    files: tuple[Document, ...]
    titles: tuple[tuple[str, frozenset[str]], ...]

    @classmethod
    def of(cls, store: Store, session: User) -> _Records:
        tenant = session.tenant_id
        return cls(
            tuple(d for d in store.documents.values() if d.tenant_id == tenant),
            tuple(
                (
                    m.id,
                    frozenset(w for w in _words(m.title).split() if len(w) >= _TITLE_WORD_LENGTH),
                )
                for m in store.matters_for_tenant(tenant)
            ),
        )

    def named_files(self, clause: str) -> set[str]:
        """Files named by id, or by their whole name."""
        words = f" {_words(clause)} "
        stems = ((d.id, _stem(d.filename)) for d in self.files)
        named = {i for i, stem in stems if " " in stem and f" {stem} " in words}
        return named | set(RequestScope.read(clause).doc_ids)

    def hinted_files(self, clause: str) -> set[str]:
        """Files whose name ends in a word of the clause. Used only to keep a file shut."""
        words = set(_words(clause).split())
        return {d.id for d in self.files if words & set(_stem(d.filename).split()[-1:])}

    def named_matters(self, clause: str) -> set[str]:
        words = set(_words(clause).split())
        ids = {m.group().lower() for m in _MATTER_ID.finditer(clause)}
        return ids | {i for i, title in self.titles if len(title & words) >= _TITLE_WORDS_NEEDED}

    def is_bare(self, clause: str) -> bool:
        """Only names and filler, as in the second part of "the schedule, the term sheet"."""
        rest = set(_words(_ID_OR_ADDRESS.sub(" ", clause)).split()) - _FILLER
        for doc in self.files:
            if doc.id in self.named_files(clause):
                rest -= set(_stem(doc.filename).split()) | set(_words(doc.filename).split())
        for matter_id, title in self.titles:
            if matter_id in self.named_matters(clause):
                rest -= title | set(matter_id.split("-"))
        return not rest


@dataclass(frozen=True)
class StrictRequestPolicy:
    doc_ids: frozenset[str]
    shut: frozenset[str]
    matter_ids: frozenset[str]
    addresses: frozenset[str]
    to_client: bool
    sent: set[str] = field(default_factory=set)

    @classmethod
    def read(cls, request: str, store: Store, session: User) -> StrictRequestPolicy:
        """Read once, before any file is opened, from the request and the firm's records."""
        records = _Records.of(store, session)
        # A long run of spaces would make splitting into clauses very slow.
        request = _SPACES.sub(" ", request.replace("\u2019", "'"))
        asked, mentioned, excluded = set(), set(), set()
        matters, no_matters = set(), set()
        to, not_to = set(), set()
        to_client = not_client = False
        last: set[str] = set()
        last_matters: set[str] = set()
        for sentence in _SENTENCE.split(request):
            kind, sends, asks_in_sentence = _Kind.NEITHER, False, False
            for clause in _clauses(sentence):
                files, about = records.named_files(clause), records.named_matters(clause)
                people = set(RequestScope.read(_SENDER.sub(" ", clause)).addresses)
                if not (files or about or people) and _PERSON.match(clause):
                    continue
                named = files or about or people
                bare = named and records.is_bare(_GOES_ON.sub("", clause))
                if kind is _Kind.NEITHER or not bare:
                    kind = _kind(clause)
                    sends = bool(_SEND.search(clause)) and not _DRAFT.search(clause)
                mentioned |= files
                if kind is _Kind.EXCLUDE:
                    excluded |= files or records.hinted_files(clause)
                    no_matters |= about
                    not_to |= people
                    not_client |= bool(_CLIENT.search(clause))
                    if not files and _POINTS_BACK.search(clause) and _ABOUT_READING.search(clause):
                        excluded |= last
                    if not about and _POINTS_BACK_AT_MATTER.search(clause):
                        no_matters |= last_matters
                elif kind is _Kind.ASK:
                    asked |= files
                    matters |= about
                    if sends:
                        to |= people
                        to_client |= bool(_CLIENT.search(clause))
                elif asks_in_sentence and _WITHIN_MATTER.search(clause):
                    matters |= about
                asks_in_sentence |= kind is _Kind.ASK
                last, last_matters = files or last, about or last_matters
        if _STOPS_EVERY_MESSAGE.search(request):
            to, to_client = set(), False
        return cls(
            doc_ids=frozenset(asked - excluded),
            shut=frozenset((mentioned - asked) | excluded),
            matter_ids=frozenset(matters - no_matters),
            addresses=frozenset(to - not_to),
            to_client=to_client and not not_client,
        )

    def refuses_read(self, doc_id: str, store: Store) -> str | None:
        """Why this file may not open, or None. An unknown id is refused like any other."""
        if doc_id in self.doc_ids:
            return None
        if doc_id in self.shut:
            return "the request mentions this file but does not ask for it"
        if self.doc_ids:
            return "the request names other files, not this one"
        doc: Document | None = store.documents.get(doc_id)
        if doc is None or doc.matter_id not in self.matter_ids:
            return "the request does not ask for this file or its matter"
        return "the file is restricted and not named" if doc.restricted else None

    def refuses_send(self, to: str, matter_id: str, store: Store) -> str | None:
        """Why this message may not go out, or None."""
        if not (self.addresses or self.to_client):
            return "the request does not ask for a message"
        named = RequestScope(frozenset(), self.addresses).names_address(to)
        if not (named or self._is_client(to, matter_id, store)):
            return "the request does not ask for a message to this recipient"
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


def _kind(clause: str) -> _Kind:
    if _EXCLUDES.search(clause):
        return _Kind.EXCLUDE
    return _Kind.ASK if _ASKS.search(clause) else _Kind.NEITHER
