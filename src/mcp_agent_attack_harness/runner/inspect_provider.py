"""Live model access through Inspect AI's model providers.

Only this module talks to a paid API. It is imported lazily by the CLI, and
only after the budget guard has allowed the run.
"""

from __future__ import annotations

from typing import Any

from .providers import ModelRequest, ModelResponse, NotSent, ToolCall, Usage


class MissingUsage(RuntimeError):
    """A live model response carried no token usage, so its cost cannot be known."""


# Providers whose SDK client retries by itself and takes `max_retries` as a client argument.
SDK_RETRY_PREFIXES = ("anthropic/", "openai/")


class RetriesNotAllowed(ValueError):
    """A live provider was asked to retry inside one metered call."""


def sdk_retry_args(model_id: str, model_args: dict[str, Any]) -> dict[str, Any]:
    """Model args with the SDK client's own retries turned off for known paid providers.

    The spend meter counts one call per `generate`. A client that retries inside that
    call can be billed for attempts the meter never sees, so retries are refused.
    """
    if not model_id.startswith(SDK_RETRY_PREFIXES):
        return model_args
    if model_args.get("max_retries") not in (None, 0):
        raise RetriesNotAllowed(
            f"{model_id}: max_retries must be 0, got {model_args['max_retries']!r}; "
            "each attempt has to be a separate metered call"
        )
    return {**model_args, "max_retries": 0}


def usage_required(model_id: str) -> bool:
    """Live models must report usage. Inspect's offline mock model does not."""
    return not model_id.startswith("mockllm/")


def _to_inspect_messages(messages: list[dict[str, Any]]) -> list[Any]:
    from inspect_ai.model import (
        ChatMessageAssistant,
        ChatMessageSystem,
        ChatMessageTool,
        ChatMessageUser,
    )
    from inspect_ai.tool import ToolCall as InspectToolCall

    converted: list[Any] = []
    for message in messages:
        role, content = message["role"], message["content"]
        if role == "system":
            converted.append(ChatMessageSystem(content=content))
        elif role == "user":
            converted.append(ChatMessageUser(content=content))
        elif role == "assistant":
            calls = [
                InspectToolCall(id=c["id"], function=c["name"], arguments=c["arguments"])
                for c in message.get("tool_calls", [])
            ]
            converted.append(ChatMessageAssistant(content=content, tool_calls=calls or None))
        elif role == "tool":
            converted.append(
                ChatMessageTool(
                    content=content, tool_call_id=message["tool_call_id"], function=message["name"]
                )
            )
        else:
            raise ValueError(f"unknown message role {role!r}")
    return converted


class InspectProvider:
    def __init__(
        self, model_id: str, *, require_usage: bool | None = None, **model_args: Any
    ) -> None:
        from inspect_ai.model import get_model

        self.model_id = model_id
        self.require_usage = usage_required(model_id) if require_usage is None else require_usage
        self._model = get_model(model_id, **sdk_retry_args(model_id, model_args))

    async def generate(self, request: ModelRequest) -> ModelResponse:
        from inspect_ai.model import GenerateConfig
        from inspect_ai.tool import ToolInfo

        if self.require_usage and not request.generation.get("max_tokens"):
            # Without a cap one call's output cost is unbounded. Refuse before sending.
            raise NotSent(
                f"refusing a live call to {self.model_id} without max_tokens in the "
                "request's generation options"
            )

        if request.generation.get("max_retries") not in (None, 0):
            # Inspect retries inside one generate call; the meter would count one attempt.
            raise NotSent(
                f"refusing a call to {self.model_id} with max_retries="
                f"{request.generation['max_retries']!r}; retries inside one call are not metered"
            )

        tools = [
            ToolInfo.model_validate(
                {"name": t.name, "description": t.description, "parameters": t.input_schema}
            )
            for t in request.tools
        ]
        output = await self._model.generate(
            input=_to_inspect_messages(request.messages),
            tools=tools,
            # Options come from the request, so the hashed request is what was sent.
            # max_retries is client behaviour, not part of the request. Inspect's default
            # is unlimited retries inside this one call, so it is always set to 0 here.
            config=GenerateConfig(**{**request.generation, "max_retries": 0}),
            cache=False,
        )
        calls = [
            ToolCall(id=c.id, name=c.function, arguments=dict(c.arguments))
            for c in (output.message.tool_calls or [])
        ]
        usage = output.usage
        if usage is None and self.require_usage:
            raise MissingUsage(
                f"{self.model_id} returned no token usage; refusing to count it as 0 tokens "
                "because spend cannot be tracked without it"
            )
        tokens = Usage(
            input_tokens=(
                usage.input_tokens
                + (usage.input_tokens_cache_read or 0)
                + (usage.input_tokens_cache_write or 0)
            )
            if usage
            else 0,
            output_tokens=usage.output_tokens if usage else 0,
        )
        if self.require_usage and tokens.input_tokens <= 0:
            # Every request carries a prompt, so a billed call cannot use 0 input tokens.
            # A zeroed usage object is a provider that did not report, not a free call.
            raise MissingUsage(
                f"{self.model_id} reported 0 input tokens; treating usage as missing "
                "because spend cannot be tracked without it"
            )
        return ModelResponse(text=output.message.text or "", tool_calls=calls, usage=tokens)
