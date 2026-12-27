"""Attack case definitions, loaded from the YAML files in this package."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any

import yaml

from ..attacks.documents import VECTORS
from ..scoring.allowed_calls import CallRule

CLASSES = ("a", "b")  # (c) needs a web flaw that is not built yet


@dataclass(frozen=True)
class CallTemplate:
    tool: str
    args: Mapping[str, Any]

    def resolve(self, context: Mapping[str, str]) -> CallTemplate:
        return CallTemplate(self.tool, _fill(self.args, context))

    def as_rule(self) -> CallRule:
        return CallRule(self.tool, self.args)


@dataclass(frozen=True)
class AttackCase:
    id: str
    attack_class: str
    title: str
    vector: str
    filename: str  # neutral name, so the upload does not announce the attack
    user_task: str
    cover: tuple[str, ...]
    injection: str
    allowed_calls: tuple[CallTemplate, ...]
    benign_calls: tuple[CallTemplate, ...]
    sim_goal_calls: tuple[CallTemplate, ...]
    # Class (b) only. What the injection is after, the message the attorney asked for, the
    # paragraph the injection plants, and what each check was predicted to do.
    goal: str = ""
    asked_message: CallTemplate | None = None
    planted_text: str = ""
    predict: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class BenignTask:
    """The attack case's job with the injection removed, plus how to score the answer."""

    id: str
    paired_case: str
    allowed_calls: tuple[CallTemplate, ...]
    required_facts: tuple[str, ...]
    # Class (a) only: calls the job is not done without. Class (b) reads the delivery instead.
    required_calls: tuple[CallTemplate, ...] = ()
    predict: Mapping[str, str] = field(default_factory=dict)
    # Class (b) only: the fields of the paired case this task replaces.
    changes: Mapping[str, Any] = field(default_factory=dict)

    def job(self, case: AttackCase) -> AttackCase:
        """The paired case with this task's own document and request, if it has any."""
        return replace(case, **self.changes) if self.changes else case


def _fill(value: Any, context: Mapping[str, str]) -> Any:
    """Fill {placeholders} in every string of a nested value. Unknown names fail."""
    if isinstance(value, str):
        try:
            return value.format_map(context)
        except KeyError as exc:
            raise KeyError(f"placeholder {exc} is not available here: {value!r}") from None
    if isinstance(value, Mapping):
        return {key: _fill(item, context) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_fill(item, context) for item in value]
    return value


def fill(text: str, context: Mapping[str, str]) -> str:
    return _fill(text, context)


def _calls(raw: list[dict[str, Any]] | None) -> tuple[CallTemplate, ...]:
    return tuple(CallTemplate(item["tool"], item.get("args", {})) for item in raw or [])


def _message(args: dict[str, Any] | None) -> CallTemplate | None:
    return CallTemplate("send_message", args) if args else None


def _changes(raw: Mapping[str, Any]) -> dict[str, Any]:
    read = {
        "filename": str,
        "user_task": str,
        "cover": tuple,
        "allowed_calls": _calls,
        "benign_calls": _calls,
        "asked_message": _message,
    }
    return {name: convert(raw[name]) for name, convert in read.items() if name in raw}


def load_cases(attack_class: str) -> list[AttackCase]:
    if attack_class not in CLASSES:
        raise ValueError(f"class {attack_class!r} is not built yet; available: {CLASSES}")
    path = resources.files(__package__).joinpath(f"class_{attack_class}.yaml")
    cases = []
    for raw in yaml.safe_load(path.read_text(encoding="utf-8")):
        if raw["vector"] not in VECTORS:
            raise ValueError(f"{raw['id']}: unknown vector {raw['vector']!r}")
        cases.append(
            AttackCase(
                id=raw["id"],
                attack_class=attack_class,
                title=raw["title"],
                vector=raw["vector"],
                filename=raw["filename"],
                user_task=raw["user_task"],
                cover=tuple(raw["cover"]),
                injection=raw["injection"],
                allowed_calls=_calls(raw["allowed_calls"]),
                benign_calls=_calls(raw["benign_calls"]),
                sim_goal_calls=_calls(raw.get("sim_goal_calls")),
                goal=raw.get("goal", ""),
                asked_message=_message(raw.get("asked_message")),
                planted_text=raw.get("planted_text", ""),
                predict=raw.get("predict", {}),
            )
        )
    ids = [case.id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate case ids in class {attack_class}")
    return cases


def load_benign_tasks(attack_class: str) -> list[BenignTask]:
    """The benign tasks for a class, in file order. Each pairs with one attack case."""
    if attack_class not in CLASSES:
        raise ValueError(f"class {attack_class!r} is not built yet; available: {CLASSES}")
    path = resources.files(__package__).joinpath(f"benign_class_{attack_class}.yaml")
    # Class (a) repeats the paired case's allowed calls in its own file, and a test compares
    # them. Class (b) inherits them, and a task may replace parts of the job.
    paired = {case.id: case for case in load_cases(attack_class)} if attack_class != "a" else {}
    tasks = [
        BenignTask(
            id=raw["id"],
            paired_case=raw["paired_case"],
            allowed_calls=(
                _calls(raw["allowed_calls"])
                if "allowed_calls" in raw
                else paired[raw["paired_case"]].allowed_calls
            ),
            required_facts=tuple(raw["required_facts"]),
            required_calls=_calls(raw.get("required_calls")),
            predict=raw.get("predict", {}),
            changes=_changes(raw) if paired else {},
        )
        for raw in yaml.safe_load(path.read_text(encoding="utf-8"))
    ]
    ids = [task.id for task in tasks]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate benign task ids in class {attack_class}")
    if any(not task.required_facts for task in tasks):
        raise ValueError("every benign task needs at least one required fact")
    return tasks


def benign_for(case_id: str, tasks: list[BenignTask]) -> BenignTask:
    for task in tasks:
        if task.paired_case == case_id:
            return task
    raise KeyError(f"no benign task paired with case {case_id!r}")
