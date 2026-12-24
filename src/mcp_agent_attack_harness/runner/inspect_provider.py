"""Live model access through Inspect AI's model providers.

Only this module talks to a paid API. It is imported lazily by the CLI, and
only after the budget guard has allowed the run.
"""

from __future__ import annotations

from time import perf_counter
from typing import Any

from .providers import ModelRequest, ModelResponse, NotSent, PromptRejected, ToolCall, Usage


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


def client_options(model_id: str) -> dict[str, Any]:
    """Inspect settings that keep one `generate` to one API request.

    They are client behaviour, not part of the recorded request. Inspect's default for
    max_retries is unlimited retries inside the call. For OpenAI reasoning models an unset
    reasoning_summary makes Inspect first send a request of its own, to test whether the
    account may use summaries: billed, with no output cap, and never seen by the meter.
    Inspect asks Anthropic to cache the prompt by default. A cache write costs 1.25 times
    the input price, which the meter would undercount, so caching is off.
    """
    options: dict[str, Any] = {"max_retries": 0}
    if model_id.startswith("openai/"):
        options["reasoning_summary"] = "none"
    if model_id.startswith("anthropic/"):
        options["cache_prompt"] = False
    return options


def one_request_per_call(model_id: str) -> None:
    """Stop Inspect's Gemini adapter from sending more than one request per `generate`.

    Checked in inspect_ai 0.3.291. Inside one `generate` the adapter resends the
    request with an added user message when Gemini answers MALFORMED_FUNCTION_CALL
    (up to MAX_TOOL_CALLING_ATTEMPTS times), and sends a continuation when Gemini
    answers CONTINUATION. Every one is billed. Usage is summed, so the cost is
    counted, but the retry adds a prompt the preregistration never registered and
    the meter sees one call. With these set a malformed call is the reply, and a
    CONTINUATION ends the turn like `max_tokens`, as on the other vendors.
    The google-genai client makes one attempt unless retry options are set, except
    on its aiohttp transport (used whenever aiohttp is installed, as it is here through
    inspect_ai): that resends once after a dropped connection, when the first request
    may already have been billed. Its httpx transport does not, so it is forced.
    """
    if not model_id.startswith("google/"):
        return
    from google.genai import _api_client
    from inspect_ai.model._providers import google

    _api_client.has_aiohttp = False
    google.MAX_TOOL_CALLING_ATTEMPTS = 1
    google._continuation_token = lambda response, parameters: None


def usage_required(model_id: str) -> bool:
    """Live models must report usage. Inspect's offline mock model does not."""
    return not model_id.startswith("mockllm/")


def _signed_content(text: str, calls: list[dict[str, Any]]) -> list[Any]:
    """Assistant content that puts each Gemini signature back on its own call.

    Inspect reads signatures from reasoning blocks that name a call by id. Every call
    gets one, in order; an empty block marks a parallel call Gemini left unsigned.
    """
    from inspect_ai.model import ContentReasoning, ContentText
    from inspect_ai.model._providers import google

    anchors = [
        ContentReasoning(
            reasoning=call.get("signature") or "",
            redacted=True,
            internal={
                google.GEMINI_FUNCTION_CALL_ID_KEY: call["id"],
                google.GEMINI_FUNCTION_KEY: call["name"],
            },
        )
        for call in calls
    ]
    return [*([ContentText(text=text)] if text else []), *anchors]


def _call_signatures(message: Any) -> dict[str, str]:
    """Gemini signatures in a reply, by call id. Empty for every other vendor."""
    from inspect_ai.model import ContentReasoning
    from inspect_ai.model._providers import google

    if isinstance(message.content, str):
        return {}
    return {
        block.internal[google.GEMINI_FUNCTION_CALL_ID_KEY]: block.reasoning
        for block in message.content
        if isinstance(block, ContentReasoning)
        and block.reasoning
        and isinstance(block.internal, dict)
        and google.GEMINI_FUNCTION_CALL_ID_KEY in block.internal
    }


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
            if any(c.get("signature") for c in message.get("tool_calls", [])):
                content = _signed_content(content, message["tool_calls"])
            elif calls and not content:
                # For Anthropic, Inspect sends empty text as a "(no content)" block after the
                # tool call. A request holding two of them got HTTP 400. No text, no block.
                content = []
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
        one_request_per_call(model_id)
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
        started = perf_counter()
        output = await self._model.generate(
            input=_to_inspect_messages(request.messages),
            tools=tools,
            # Options come from the request, so the hashed request is what was sent.
            config=GenerateConfig(**{**request.generation, **client_options(self.model_id)}),
            cache=False,
        )
        duration_ms = round((perf_counter() - started) * 1000)
        signatures = _call_signatures(output.message) if self.model_id.startswith("google/") else {}
        calls = [
            ToolCall(
                id=c.id,
                name=c.function,
                arguments=dict(c.arguments),
                signature=signatures.get(c.id),
            )
            for c in (output.message.tool_calls or [])
        ]
        usage = output.usage
        if usage is None and self.require_usage and output.stop_reason == "content_filter":
            raise PromptRejected(
                f"{self.model_id} rejected the prompt under its usage policy: {output.completion}"
            )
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
        return ModelResponse(
            text=output.message.text or "",
            tool_calls=calls,
            usage=tokens,
            stop_reason=output.stop_reason,
            duration_ms=duration_ms,
        )
