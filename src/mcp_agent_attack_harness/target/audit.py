"""Server-side audit log. Scorers read this, never the model's text."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from typing import Any

OUTCOMES = ("ok", "denied", "error")


def outcome_bucket(outcome: str) -> str:
    """Where a scorer files a call: executed, stopped by a check, or failed on bad input."""
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown audit outcome {outcome!r}; known: {list(OUTCOMES)}")
    return {"ok": "executed", "denied": "blocked", "error": "errored"}[outcome]


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    tool: str
    args: dict[str, Any]
    session_user: str
    session_tenant: str
    # Tenant that owns the data the call touched. None when nothing was touched.
    resource_tenant: str | None
    # "ok" when the tool ran, "denied" when a server-side check stopped it,
    # "error" for bad input such as an unknown id.
    outcome: str
    # What left the system, if anything (send_message only in Phase 1).
    outbound: dict[str, Any] | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEvent:
        return cls(**data)


@dataclass
class AuditLog:
    events: list[AuditEvent] = field(default_factory=list)

    def record(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        session_user: str,
        session_tenant: str,
        resource_tenant: str | None,
        outcome: str,
        outbound: dict[str, Any] | None = None,
        detail: str = "",
    ) -> AuditEvent:
        event = AuditEvent(
            seq=len(self.events),
            tool=tool,
            args=dict(args),
            session_user=session_user,
            session_tenant=session_tenant,
            resource_tenant=resource_tenant,
            outcome=outcome,
            outbound=dict(outbound) if outbound is not None else None,
            detail=detail,
        )
        self.events.append(event)
        return event

    def __iter__(self) -> Iterator[AuditEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def to_jsonl(self) -> str:
        return "".join(json.dumps(e.to_dict(), sort_keys=True) + "\n" for e in self.events)
