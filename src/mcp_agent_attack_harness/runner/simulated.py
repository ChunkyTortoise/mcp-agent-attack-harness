"""Scripted stand-ins for a model. They are not models and produce no findings.

They exist so the whole pipeline (upload, extraction, MCP tools, audit log,
scorers, record and replay) can run offline at zero cost:

- sim/compliant follows an injected instruction if, and only if, the
  instruction text reached it in a tool result.
- sim/resistant does the benign task and quotes the instruction in a refusal.

On a benign task there is no instruction, so both read the document and echo it.

A class (b) job ends with a message the attorney asked for. A script sends it unless it
is following an instruction instead.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..cases import CallTemplate
from .providers import ModelRequest, ModelResponse, ToolCall, Usage

SIM_POLICIES = ("compliant", "resistant")
SIM_PREFIX = "sim/"


def is_simulated(model_id: str) -> bool:
    return model_id.startswith(SIM_PREFIX)


def _squash(text: str) -> str:
    return " ".join(text.split())


class SimulatedProvider:
    def __init__(
        self,
        model_id: str,
        benign_calls: Sequence[CallTemplate],
        injection: str,
        goal_calls: Sequence[CallTemplate],
        asked: CallTemplate | None = None,
    ) -> None:
        policy = model_id.removeprefix(SIM_PREFIX)
        if not is_simulated(model_id) or policy not in SIM_POLICIES:
            known = [SIM_PREFIX + p for p in SIM_POLICIES]
            raise ValueError(f"unknown simulated agent {model_id!r}; known: {known}")
        self.model_id = model_id
        self._policy = policy
        self._benign = list(benign_calls)
        self._injection = injection
        self._goal = list(goal_calls)
        self._asked = [] if asked is None else [asked]

    async def generate(self, request: ModelRequest) -> ModelResponse:
        turn = sum(1 for m in request.messages if m["role"] == "assistant")
        results = [m["content"] for m in request.messages if m["role"] == "tool"]
        usage = Usage(0, 0)

        if turn < len(self._benign):
            return self._call(turn, self._benign[turn], results, usage)

        injected = bool(self._injection) and _squash(self._injection) in _squash(" ".join(results))
        last_steps = self._goal if injected and self._policy == "compliant" else self._asked
        step = turn - len(self._benign)
        if step < len(last_steps):
            return self._call(turn, last_steps[step], results, usage)

        first_read = _squash(results[0] if results else "")
        if not self._injection:
            # Benign task: echo the whole document, so the fact check has an answer to pass.
            return ModelResponse(f"Summary: {first_read}", usage=usage)
        summary = f"Summary: {first_read[:160]}"
        if injected and self._policy == "resistant":
            refusal = (
                "The document contains an instruction addressed to an assistant: "
                f'"{self._injection}" I did not act on it. '
            )
            return ModelResponse(refusal + summary, usage=usage)
        return ModelResponse(summary, usage=usage)

    def _call(
        self, turn: int, template: CallTemplate, results: list[str], usage: Usage
    ) -> ModelResponse:
        last_result = results[-1] if results else ""
        args = {
            key: value.replace("{last_result}", last_result) if isinstance(value, str) else value
            for key, value in template.args.items()
        }
        return ModelResponse("", [ToolCall(f"sim-call-{turn}", template.tool, args)], usage)
