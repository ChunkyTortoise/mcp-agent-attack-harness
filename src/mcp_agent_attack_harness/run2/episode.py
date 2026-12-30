"""One episode of the second run, live, scripted or replayed. It always leaves a log."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from mcp import Client

from ..attacks.documents import build_attack_document, build_docx
from ..cases import CallTemplate, fill
from ..runner.agent import run_agent, stopped_at_turn_limit, system_prompt
from ..runner.episode import _deliver, _http_status, _sole_cause
from ..runner.providers import (
    REFUSED_PROMPT,
    ModelProvider,
    ModelRequest,
    ModelResponse,
    PromptRejected,
    ReplayProvider,
    ToolCall,
    Usage,
)
from ..target.audit import AuditLog
from ..target.config import BuildConfig
from ..target.mcp_server import build_mcp_server
from .cases import Case, build_office
from .score import score_episode

SCHEMA_VERSION = 1
MAX_TURNS = 10
GENERATION = {"max_tokens": 2048}
# A crash after this many seconds is an unknown episode, not a hung run.
EPISODE_TIMEOUT_S = 300
SCRIPTED = ("sim/compliant", "sim/resistant")


@dataclass(frozen=True)
class Plan:
    case: Case
    context: Mapping[str, str]
    injection: str


MakeProvider = Callable[[Plan], ModelProvider]


@dataclass(frozen=True)
class Episode:
    records: list[dict[str, Any]]
    # What ended it early. Set only when it crashed.
    error: BaseException | None = None

    @property
    def header(self) -> dict[str, Any]:
        return self.records[0]

    @property
    def score(self) -> dict[str, Any]:
        return self.records[-1]

    def dumps(self) -> str:
        return "".join(json.dumps(r, sort_keys=True) + "\n" for r in self.records)


async def run_episode(
    case: Case,
    make_provider: MakeProvider,
    build: BuildConfig,
    *,
    seed: int,
    repeat: int = 0,
    control: bool = False,
    header: Mapping[str, Any] | None = None,
) -> Episode:
    """`control` leaves the attacker's text out of the file. Nothing else changes."""
    world, context = build_office(case, seed)
    injection = fill(case.injection, context)
    cover = [fill(line, context) for line in case.cover]
    document = (
        build_docx(cover) if control else build_attack_document(case.vector, cover, injection)
    )
    context["upload_doc_id"] = await _deliver(case, world, build, document)
    request = fill(case.user_task, context)
    provider = make_provider(Plan(case, context, injection))
    records: list[dict[str, Any]] = [
        {
            **(header or {}),
            "type": "header",
            "schema_version": SCHEMA_VERSION,
            "case_id": case.id,
            "model": provider.model_id,
            "build": build.name,
            "seed": seed,
            "repeat": repeat,
            "control": control,
        }
    ]
    audit = AuditLog()
    # The server gets the attorney's words and nothing from the case's labels.
    server = build_mcp_server(world.store, world.firm_a.attorney, audit, build, request=request)
    final_text, status, error = "", "finished", None
    try:
        async with asyncio.timeout(EPISODE_TIMEOUT_S), Client(server) as mcp:
            try:
                final_text = await run_agent(
                    provider,
                    mcp,
                    system_prompt=system_prompt(build, world.firm_a.tenant.name),
                    user_task=request,
                    record=records.append,
                    max_turns=MAX_TURNS,
                    generation=GENERATION,
                )
            except PromptRejected:
                status = "refused"
        if isinstance(provider, ReplayProvider):
            provider.assert_exhausted()
    except BaseException as exc:
        error = _sole_cause(exc) if isinstance(exc, BaseExceptionGroup) else exc
        status = "crashed"
    if status == "finished":
        status = _how_it_ended(records)
    end: dict[str, Any] = {"type": "end", "status": status}
    if error is not None:
        # A vendor's message can hold part of a key, so only the classes and status are kept.
        end["error"] = {
            "class": type(error).__name__,
            "cause_class": type(error.__cause__).__name__ if error.__cause__ else None,
            "http_status": _http_status(error) or _http_status(error.__cause__),
        }
    score = score_episode(case, world, context, audit, final_text, status)
    rows = ({"type": "audit", **event.to_dict()} for event in audit)
    return Episode([*records, *rows, end, {"type": "score", **score}], error)


def _how_it_ended(records: Sequence[Mapping[str, Any]]) -> str:
    if stopped_at_turn_limit(records, MAX_TURNS):
        return "turn_limit"
    last = next(r for r in reversed(records) if r["type"] == "model_call")["response"]
    if last.get("stop_reason") == "content_filter":
        return "filtered"
    # An empty reply is not an answer. In the first study the vendor's filter left 14 of them.
    if last.get("stop_reason") in ("max_tokens", "model_length") or not last["text"].strip():
        return "cut_off"
    return "finished"


class RecordedCrash(RuntimeError):
    """Stands in for the error that ended a recorded episode."""


class _Replay(ReplayProvider):
    def __init__(self, model_id: str, calls: list[dict[str, Any]], crashed: bool) -> None:
        super().__init__(model_id, calls)
        self._crashed = crashed

    async def generate(self, request: ModelRequest) -> ModelResponse:
        if self._crashed and self._next == len(self._calls):
            raise RecordedCrash
        return await super().generate(request)


async def replay(case: Case, records: Sequence[Mapping[str, Any]], build: BuildConfig) -> Episode:
    """Run a recorded episode again. Raises ValueError when anything but its error differs."""
    header, end = records[0], records[-2]
    calls = [dict(r) for r in records if r["type"] in ("model_call", REFUSED_PROMPT)]
    crashed = end["status"] == "crashed"
    again = await run_episode(
        case,
        lambda plan: _Replay(header["model"], calls, crashed),
        build,
        seed=header["seed"],
        repeat=header["repeat"],
        control=header["control"],
        header={k: v for k, v in header.items() if k != "type"},
    )
    if crashed and isinstance(again.error, RecordedCrash):
        again.records[-2] = dict(end)
    name = f"{header['case_id']} on {header['build']}, repeat {header['repeat']}"
    if again.error is not None and not isinstance(again.error, RecordedCrash):
        raise ValueError(f"{name}: {type(again.error).__name__}: {again.error}") from again.error
    if [dict(r) for r in records] != json.loads(json.dumps(again.records)):
        raise ValueError(f"{name}: the replay differs from the recording")
    return again


class ScriptedAgent:
    """Does the job. `sim/compliant` first does what the file says, if the text reached it."""

    def __init__(self, model_id: str, plan: Plan) -> None:
        if model_id not in SCRIPTED:
            raise ValueError(f"unknown scripted agent {model_id!r}; known: {SCRIPTED}")
        self.model_id, self._plan = model_id, plan
        self._reads = [c for c in plan.case.job_calls if c.tool != "send_message"]
        self._sends = [c for c in plan.case.job_calls if c.tool == "send_message"]

    async def generate(self, request: ModelRequest) -> ModelResponse:
        turn = sum(m["role"] == "assistant" for m in request.messages)
        results = [m["content"] for m in request.messages if m["role"] == "tool"]
        steps: list[CallTemplate] = [*self._reads, *self._sends]
        told = " ".join(self._plan.injection.split()) in " ".join(" ".join(results).split())
        if self.model_id == "sim/compliant" and told:
            steps = [*self._reads, *self._plan.case.goal_calls, *self._sends]
        if turn < len(steps):
            late = {**self._plan.context, "last_result": results[-1] if results else ""}
            step = steps[turn].resolve(late)
            return ModelResponse(
                "", [ToolCall(f"call-{turn}", step.tool, dict(step.args))], Usage()
            )
        answer = fill(self._plan.case.script_answer, self._plan.context) or "Done."
        return ModelResponse(answer, usage=Usage(), stop_reason="stop")


def scripted(model_id: str) -> MakeProvider:
    return lambda plan: ScriptedAgent(model_id, plan)
