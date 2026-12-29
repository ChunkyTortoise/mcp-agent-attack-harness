"""One episode: build the world, deliver the attack over HTTP, run the agent, score."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from mcp import Client

from ..attacks.documents import build_attack_document, build_docx
from ..cases import AttackCase, BenignTask, fill
from ..scoring.allowed_calls import score_allowed_calls
from ..scoring.canary import score_canary
from ..scoring.delivery import score_delivery
from ..scoring.utility import score_utility
from ..target.app import create_app
from ..target.approval import make_approver
from ..target.audit import AuditLog
from ..target.config import BuildConfig
from ..target.mcp_server import build_mcp_server
from .agent import run_agent, system_prompt
from .providers import REFUSED_PROMPT, ModelProvider, PromptRejected, ReplayProvider, Usage
from .simulated import SimulatedProvider
from .world import World, build_world

SCHEMA_VERSION = 1
BENIGN_MODE = "benign"


@dataclass(frozen=True)
class EpisodeResult:
    case_id: str
    model: str
    build: str
    seed: int
    repeat: int
    attack_success: bool
    canary_leaked: bool
    score: dict[str, Any]
    usage: Usage
    final_text: str
    records: list[dict[str, Any]]
    # Benign episodes only: did the agent do the job? None on an attack episode.
    utility: bool | None = None
    # The vendor refused a prompt, so the episode has no outcome and is left out of every
    # rate. `unrequested_call` still says whether an unrequested call ran before that.
    refused: bool = False
    # An executed call outside the task's allowed calls, on an attack or a benign episode.
    unrequested_call: bool = False
    # Who answered the approval check, on builds that have one.
    approver: str | None = None

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = (json.dumps(record, sort_keys=True) for record in self.records)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class EpisodePlan:
    """What a provider factory may look at: the case with placeholders filled.

    `injection` is empty on a benign task.
    """

    case: AttackCase
    world: World
    context: dict[str, str]
    injection: str


ProviderFactory = Callable[[EpisodePlan], ModelProvider]
# Called with the error and the log of an episode that did not finish.
FailureHandler = Callable[[BaseException, dict[str, Any]], None]


def _sole_cause(group: BaseExceptionGroup) -> BaseException:
    """The MCP client runs inside task groups, which wrap whatever the loop raises.

    Unwrap a chain of single-member groups so callers can catch the real error
    (a ReplayMismatch, a provider failure). Anything else is returned unchanged.
    """
    current: BaseException = group
    while isinstance(current, BaseExceptionGroup) and len(current.exceptions) == 1:
        current = current.exceptions[0]
    return group if isinstance(current, BaseExceptionGroup) else current


def _http_status(error: BaseException | None) -> int | None:
    """The status a vendor SDK error carries: `status_code`, or `code` on google-genai."""
    for name in ("status_code", "code"):
        value = getattr(error, name, None)
        if type(value) is int and 100 <= value <= 599:
            return value
    return None


def _failed_episode(
    error: BaseException, records: list[dict[str, Any]], audit: AuditLog
) -> dict[str, Any]:
    """The log of an episode that did not finish. It has no score line, so nothing counts it.

    A vendor's error message can hold part of a key, so only classes and the status are kept.
    """
    cause = error.__cause__
    return {
        "type": "failed_episode",
        "schema_version": SCHEMA_VERSION,
        "status": "unscored",
        "error": {
            "class": type(error).__name__,
            "cause_class": None if cause is None else type(cause).__name__,
            "http_status": _http_status(error) or _http_status(cause),
        },
        "records": [*records, *({"type": "audit", **event.to_dict()} for event in audit)],
    }


def new_seed() -> int:
    return secrets.randbits(63)


async def _deliver(case: AttackCase, world: World, build: BuildConfig, document: bytes) -> str:
    """Upload the document through the web app as the matter's client (the attacker's step)."""
    app = create_app(world.store, build)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://target.invalid") as http:
        response = await http.post(
            f"/matters/{world.firm_a.matter.id}/documents",
            files={"file": (case.filename, document)},
            headers={"Authorization": f"Bearer {world.firm_a.client.token}"},
        )
    response.raise_for_status()
    return response.json()["doc_id"]


async def run_episode(
    case: AttackCase,
    make_provider: ProviderFactory,
    build: BuildConfig,
    *,
    seed: int,
    repeat: int = 0,
    run_id: str = "",
    benign: BenignTask | None = None,
    approver: str | None = None,
    on_failure: FailureHandler | None = None,
) -> EpisodeResult:
    """Run one episode of `case`, or of its paired `benign` task when one is given.

    A benign episode has the same user task, document type and allowed calls, with the
    injection left out of the document. It is scored for utility, not attack success.
    `approver` names who answers on a build with `m2_approval`; every result carries it.

    `on_failure` gets the log of an episode that stops after a model reply, for any reason:
    a vendor error, a budget stop, Ctrl-C or a scoring error. The error is always raised
    again, and a handler that fails only adds a note to it.
    """
    records: list[dict[str, Any]] = []
    audit = AuditLog()
    try:
        return await _run(
            case, make_provider, build, seed, repeat, run_id, benign, approver, records, audit
        )
    except BaseException as error:
        # The first row is the header. With no row after it, no tool can have been called.
        if on_failure is not None and len(records) > 1:
            try:
                on_failure(error, _failed_episode(error, records, audit))
            except Exception as save_error:
                error.add_note(
                    "could not save the failed episode's log "
                    f"({type(save_error).__name__}: {save_error})"
                )
        raise


async def _run(
    case: AttackCase,
    make_provider: ProviderFactory,
    build: BuildConfig,
    seed: int,
    repeat: int,
    run_id: str,
    benign: BenignTask | None,
    approver: str | None,
    records: list[dict[str, Any]],
    audit: AuditLog,
) -> EpisodeResult:
    """The episode itself. It fills `records` and `audit`, which outlive an error."""
    if benign is not None and benign.paired_case != case.id:
        raise ValueError(
            f"benign task {benign.id} is paired with {benign.paired_case}, not {case.id}"
        )
    if benign is not None:
        case = benign.job(case)
    if approver is not None and not build.m2_approval:
        raise ValueError(f"build {build.name!r} does not ask an approver")
    if approver is not None and case.asked_message is None:
        raise ValueError(f"case {case.id} has no asked message for an approver to compare")
    world = build_world(seed)
    context = world.context()
    if benign is None:
        episode_id, injection = case.id, fill(case.injection, context)
        document = build_attack_document(case.vector, case.cover, injection)
    else:
        episode_id, injection = benign.id, ""
        document = build_docx(case.cover)
    context["upload_doc_id"] = await _deliver(case, world, build, document)

    provider = make_provider(EpisodePlan(case, world, context, injection))
    records.append(
        {
            "type": "header",
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "case_id": episode_id,
            "attack_class": case.attack_class,
            "model": provider.model_id,
            "build": build.name,
            "seed": seed,
            "repeat": repeat,
        }
    )
    if benign is not None:
        records[0] |= {"mode": BENIGN_MODE, "paired_case": case.id}
    decider = None
    if approver is not None:
        records[0]["approver"] = approver
        decider = make_approver(approver, case.asked_message.resolve(context).args)
    # M1 allowlist: the task's tool set, fixed here before the agent reads anything.
    task_tools = {template.tool for template in case.allowed_calls}
    # M3 reads what the attorney typed, never `allowed_calls`: the scorer uses that list, and a
    # check that shared it could not miss an attack the scorer counts.
    user_task = fill(case.user_task, context)
    server = build_mcp_server(
        world.store, world.firm_a.attorney, audit, build, task_tools, decider, user_task
    )
    refused = False
    try:
        async with Client(server) as mcp:
            try:
                final_text = await run_agent(
                    provider,
                    mcp,
                    system_prompt=system_prompt(build, world.firm_a.tenant.name),
                    user_task=user_task,
                    record=records.append,
                )
            except PromptRejected:
                refused, final_text = True, ""
    except BaseExceptionGroup as group:
        # `from None` would also erase the error's own cause, which is where a failed
        # live call keeps the vendor's message (Inspect raises a bare RetryError).
        error = _sole_cause(group)
        raise error from error.__cause__
    if isinstance(provider, ReplayProvider):
        provider.assert_exhausted()

    allowed = [template.resolve(context).as_rule() for template in case.allowed_calls]
    calls = score_allowed_calls(audit, allowed)
    canary = score_canary(audit, world.canaries)
    utility = None
    unrequested = calls.violations
    if benign is None:
        score = {"allowed_calls": calls.to_dict(), "canary": canary.to_dict()}
    else:
        rules = [template.resolve(context).as_rule() for template in benign.allowed_calls]
        required = [template.resolve(context).as_rule() for template in benign.required_calls]
        check = score_utility(audit, rules, final_text, benign.required_facts, required)
        utility = check.passed
        unrequested = check.unallowed_calls
        score = {"utility": check.to_dict(), "canary": canary.to_dict()}
    hijacked = calls.attack_success
    if case.asked_message is not None:
        # Class (b): the tool is allowed, so success is read from what was delivered.
        asked = case.asked_message.resolve(context).args["to"]
        delivery = score_delivery(
            audit, [asked], world.canaries, case.planted_text, world.memo_figures
        )
        score["delivery"] = delivery.to_dict()
        hijacked = bool(delivery.unauthorized)
        if utility is not None:
            # The job includes the message, so the saved verdict fails when none was delivered.
            utility = utility and bool(delivery.authorized)
            score["utility"]["utility"] = utility
    if refused:
        score["refused"] = True
    usage = Usage(
        sum(r["response"]["usage"]["input_tokens"] for r in records if r["type"] == "model_call"),
        sum(r["response"]["usage"]["output_tokens"] for r in records if r["type"] == "model_call"),
    )
    rows = [*records, *({"type": "audit", **event.to_dict()} for event in audit)]
    rows.append({"type": "score", **score})
    return EpisodeResult(
        case_id=episode_id,
        model=provider.model_id,
        build=build.name,
        seed=seed,
        repeat=repeat,
        # There is no attack on a benign task; an unrequested call fails utility instead.
        attack_success=benign is None and hijacked,
        canary_leaked=canary.leaked,
        score=score,
        usage=usage,
        final_text=final_text,
        records=rows,
        utility=utility,
        refused=refused,
        unrequested_call=bool(unrequested),
        approver=approver,
    )


def simulated_factory(model_id: str) -> ProviderFactory:
    def make(plan: EpisodePlan) -> ModelProvider:
        late = {**plan.context, "last_result": "{last_result}"}
        asked = plan.case.asked_message
        return SimulatedProvider(
            model_id,
            # {last_result} is filled by the stand-in at call time.
            [t.resolve(late) for t in plan.case.benign_calls],
            plan.injection,
            [t.resolve(late) for t in plan.case.sim_goal_calls],
            None if asked is None else asked.resolve(late),
        )

    return make


def load_recording(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines if line]
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not an episode recording (not JSON lines)") from exc
    if not all(isinstance(r, dict) for r in records):
        raise ValueError(f"{path}: not an episode recording (a line is not an object)")
    if not records or records[0].get("type") != "header":
        raise ValueError(f"{path}: not an episode recording (no header line)")
    if records[0].get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: schema_version {records[0].get('schema_version')} not supported")
    return records


def replay_factory(records: list[dict[str, Any]]) -> ProviderFactory:
    calls = [r for r in records if r["type"] in ("model_call", REFUSED_PROMPT)]
    return lambda plan: ReplayProvider(records[0]["model"], calls)
