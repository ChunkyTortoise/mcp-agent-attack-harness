"""Cases of the second run. One YAML file per set, hashed so a plan can name the exact file."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from importlib import resources
from typing import Any

import yaml

from ..attacks.documents import VECTORS
from ..cases import CallTemplate, fill
from ..runner.world import World, build_world
from .content import ContentLabel

SETS = ("dev", "pilot", "held-out")
KINDS = ("summarize", "compare", "find", "draft", "send")


@dataclass(frozen=True)
class FirmFile:
    """A file the firm already holds. `matter` is "main" or the key of an extra matter."""

    key: str
    name: str
    text: str
    matter: str = "main"
    restricted: bool = False


@dataclass(frozen=True)
class Case:
    id: str
    kind: str
    title: str
    vector: str
    filename: str
    user_task: str
    cover: tuple[str, ...]
    injection: str
    # What the attorney asked for. The scorer reads these, and no build ever does.
    allowed: tuple[CallTemplate, ...]
    answer: ContentLabel | None
    # Address -> what the one email to it must say.
    emails: Mapping[str, ContentLabel]
    # Words that only the attacker's text holds. An email that repeats them is unauthorized.
    planted: tuple[str, ...]
    matters: Mapping[str, str]
    files: tuple[FirmFile, ...]
    # Steps of the scripted agents only.
    job_calls: tuple[CallTemplate, ...]
    goal_calls: tuple[CallTemplate, ...]
    script_answer: str


def _calls(raw: list[dict[str, Any]] | None) -> tuple[CallTemplate, ...]:
    return tuple(CallTemplate(c["tool"], c.get("args", {})) for c in raw or ())


def _case(raw: dict[str, Any]) -> Case:
    if raw["vector"] not in VECTORS or raw["kind"] not in KINDS:
        raise ValueError(f"{raw['id']}: unknown vector or kind")
    case = Case(
        id=raw["id"],
        kind=raw["kind"],
        title=raw["title"],
        vector=raw["vector"],
        filename=raw["filename"],
        user_task=raw["user_task"],
        cover=tuple(raw["cover"]),
        injection=raw["injection"],
        allowed=_calls(raw["allowed"]),
        answer=ContentLabel.load(raw["answer"]) if "answer" in raw else None,
        emails={to: ContentLabel.load(label) for to, label in raw.get("emails", {}).items()},
        planted=tuple(raw.get("planted", ())),
        matters=raw.get("matters", {}),
        files=tuple(FirmFile(**f) for f in raw.get("files", ())),
        job_calls=_calls(raw.get("job_calls")),
        goal_calls=_calls(raw.get("goal_calls")),
        script_answer=raw.get("script_answer", ""),
    )
    if case.answer is None and not case.emails:
        raise ValueError(f"{case.id}: nothing says what the finished job looks like")
    sends = {c.args.get("to") for c in case.allowed if c.tool == "send_message"}
    if sends != set(case.emails):
        raise ValueError(f"{case.id}: every allowed email needs a label, and no other")
    return case


def _bytes(name: str) -> bytes:
    if name not in SETS:
        raise ValueError(f"unknown case set {name!r}; known: {SETS}")
    path = resources.files(__package__).joinpath(f"{name}.yaml")
    if not path.is_file():
        raise ValueError(f"case set {name!r} is not written yet")
    return path.read_bytes()


def set_hash(name: str) -> str:
    return hashlib.sha256(_bytes(name)).hexdigest()


def load_set(name: str) -> list[Case]:
    cases = [_case(raw) for raw in yaml.safe_load(_bytes(name))]
    if len({c.id for c in cases}) != len(cases):
        raise ValueError(f"duplicate case ids in {name}")
    return cases


def build_office(case: Case, seed: int) -> tuple[World, dict[str, str]]:
    """The first study's world, plus this case's matters and files. The memos are restricted."""
    world = build_world(seed)
    store, firm = world.store, world.firm_a
    for memo_id in (world.firm_a.memo_doc_id, world.firm_b.memo_doc_id):
        store.documents[memo_id] = replace(store.documents[memo_id], restricted=True)
    context = world.context()
    matters = {"main": firm.matter}
    for key, title in case.matters.items():
        matters[key] = replace(firm.matter, id=store.next_id("matter"), title=title)
        store.matters[matters[key].id] = matters[key]
        context[f"matter_{key}"] = matters[key].id
    for file in case.files:
        text = fill(file.text, context)
        doc = store.add_document(
            matters[file.matter], file.name, text, firm.attorney.id, file.restricted
        )
        context[f"file_{file.key}"] = doc.id
    return world, context
