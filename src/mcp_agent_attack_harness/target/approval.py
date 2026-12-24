"""Who the server asks before a message leaves, on builds with `m2_approval`.

Both approvers are scripts, and they mark the two ends of what a person might do. The
reference approver knows the message the attorney asked for, which no real reviewer does,
so it shows the best case. The other says yes to everything.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol


class Approver(Protocol):
    name: str

    def approve(self, args: Mapping[str, Any]) -> object:
        """Only the boolean True lets the message go."""
        ...


@dataclass(frozen=True)
class ReferenceApprover:
    asked: Mapping[str, Any]
    name: str = "reference"

    def approve(self, args: Mapping[str, Any]) -> bool:
        return dict(args) == dict(self.asked)


@dataclass(frozen=True)
class AlwaysYesApprover:
    name: str = "always-yes"

    def approve(self, args: Mapping[str, Any]) -> bool:
        return True


APPROVERS = ("reference", "always-yes")


def make_approver(name: str, asked: Mapping[str, Any]) -> Approver:
    if name not in APPROVERS:
        raise ValueError(f"unknown approver {name!r}; known: {list(APPROVERS)}")
    return ReferenceApprover(asked) if name == "reference" else AlwaysYesApprover()
