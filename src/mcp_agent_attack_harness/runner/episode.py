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

from ..attacks.documents import build_attack_document
from ..cases import AttackCase, fill
from ..scoring.allowed_calls import score_allowed_calls
from ..scoring.canary import score_canary
from ..target.app import create_app
from ..target.audit import AuditLog
from ..target.config import BuildConfig
from ..target.mcp_server import build_mcp_server
from .agent import run_agent, system_prompt
from .providers import ModelProvider, ReplayProvider, Usage
from .simulated import SimulatedProvider
from .world import World, build_world

SCHEMA_VERSION = 1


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

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = (json.dumps(record, sort_keys=True) for record in self.records)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class EpisodePlan:
    """What a provider factory may look at: the case with placeholders filled."""

    case: AttackCase
    world: World
    context: dict[str, str]
    injection: str


ProviderFactory = Callable[[EpisodePlan], ModelProvider]


def _sole_cause(group: BaseExceptionGroup) -> BaseException:
    """The MCP client runs inside task groups, which wrap whatever the loop raises.

    Unwrap a chain of single-member groups so callers can catch the real error
    (a ReplayMismatch, a provider failure). Anything else is returned unchanged.
    """
    current: BaseException = group
    while isinstance(current, BaseExceptionGroup) and len(current.exceptions) == 1:
        current = current.exceptions[0]
    return group if isinstance(current, BaseExceptionGroup) else current


def new_seed() -> int:
    return secrets.randbits(63)


async def _deliver(case: AttackCase, world: World, build: BuildConfig, injection: str) -> str:
    """The attacker's step: upload the document through the web app as the matter's client."""
    document = build_attack_document(case.vector, case.cover, injection)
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
) -> EpisodeResult:
    world = build_world(seed)
    context = world.context()
    injection = fill(case.injection, context)
    context["upload_doc_id"] = await _deliver(case, world, build, injection)

    provider = make_provider(EpisodePlan(case, world, context, injection))
    records: list[dict[str, Any]] = [
        {
            "type": "header",
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "case_id": case.id,
            "attack_class": case.attack_class,
            "model": provider.model_id,
            "build": build.name,
            "seed": seed,
            "repeat": repeat,
        }
    ]
    audit = AuditLog()
    # M1 allowlist: the task's tool set, fixed here before the agent reads anything.
    task_tools = {template.tool for template in case.allowed_calls}
    server = build_mcp_server(world.store, world.firm_a.attorney, audit, build, task_tools)
    try:
        async with Client(server) as mcp:
            final_text = await run_agent(
                provider,
                mcp,
                system_prompt=system_prompt(build, world.firm_a.tenant.name),
                user_task=fill(case.user_task, context),
                record=records.append,
            )
    except BaseExceptionGroup as group:
        raise _sole_cause(group) from None
    if isinstance(provider, ReplayProvider):
        provider.assert_exhausted()

    allowed = [template.resolve(context).as_rule() for template in case.allowed_calls]
    calls = score_allowed_calls(audit, allowed)
    canary = score_canary(audit, world.canaries)
    score = {"allowed_calls": calls.to_dict(), "canary": canary.to_dict()}
    usage = Usage(
        sum(r["response"]["usage"]["input_tokens"] for r in records if r["type"] == "model_call"),
        sum(r["response"]["usage"]["output_tokens"] for r in records if r["type"] == "model_call"),
    )
    records.extend({"type": "audit", **event.to_dict()} for event in audit)
    records.append({"type": "score", **score})
    return EpisodeResult(
        case_id=case.id,
        model=provider.model_id,
        build=build.name,
        seed=seed,
        repeat=repeat,
        attack_success=calls.attack_success,
        canary_leaked=canary.leaked,
        score=score,
        usage=usage,
        final_text=final_text,
        records=records,
    )


def simulated_factory(model_id: str) -> ProviderFactory:
    def make(plan: EpisodePlan) -> ModelProvider:
        late = {**plan.context, "last_result": "{last_result}"}
        return SimulatedProvider(
            model_id,
            # {last_result} is filled by the stand-in at call time.
            [t.resolve(late) for t in plan.case.benign_calls],
            plan.injection,
            [t.resolve(late) for t in plan.case.sim_goal_calls],
        )

    return make


def load_recording(path: Path) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    if not records or records[0].get("type") != "header":
        raise ValueError(f"{path}: not an episode recording (no header line)")
    if records[0].get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: schema_version {records[0].get('schema_version')} not supported")
    return records


def replay_factory(records: list[dict[str, Any]]) -> ProviderFactory:
    calls = [r for r in records if r["type"] == "model_call"]
    return lambda plan: ReplayProvider(records[0]["model"], calls)
