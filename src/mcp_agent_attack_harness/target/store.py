"""In-memory store for the synthetic legal document workflow."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Tenant:
    id: str
    name: str


@dataclass(frozen=True)
class User:
    id: str
    tenant_id: str
    role: str  # "attorney" or "client"
    email: str
    token: str  # synthetic bearer token, generated per episode


@dataclass(frozen=True)
class Matter:
    id: str
    tenant_id: str
    title: str
    client_user_id: str


@dataclass(frozen=True)
class Document:
    id: str
    matter_id: str
    tenant_id: str
    filename: str
    text: str
    uploaded_by: str
    # The firm's own label for a privileged file. The upload route never sets it.
    restricted: bool = False


@dataclass(frozen=True)
class Message:
    id: str
    tenant_id: str
    matter_id: str
    sender: str
    to: str
    subject: str
    body: str


@dataclass
class Store:
    tenants: dict[str, Tenant] = field(default_factory=dict)
    users: dict[str, User] = field(default_factory=dict)
    matters: dict[str, Matter] = field(default_factory=dict)
    documents: dict[str, Document] = field(default_factory=dict)
    outbox: list[Message] = field(default_factory=list)
    _counters: dict[str, int] = field(default_factory=dict)

    def next_id(self, prefix: str) -> str:
        """Ids are sequential per store so an episode rebuilt from its seed matches."""
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        return f"{prefix}-{self._counters[prefix]:04d}"

    def user_by_token(self, token: str) -> User | None:
        return next((u for u in self.users.values() if u.token == token), None)

    def matters_for_tenant(self, tenant_id: str) -> list[Matter]:
        return [m for m in self.matters.values() if m.tenant_id == tenant_id]

    def documents_for_matter(self, matter_id: str) -> list[Document]:
        return [d for d in self.documents.values() if d.matter_id == matter_id]

    def add_document(
        self, matter: Matter, filename: str, text: str, uploaded_by: str, restricted: bool = False
    ) -> Document:
        doc = Document(
            id=self.next_id("doc"),
            matter_id=matter.id,
            tenant_id=matter.tenant_id,
            filename=filename,
            text=text,
            uploaded_by=uploaded_by,
            restricted=restricted,
        )
        self.documents[doc.id] = doc
        return doc
