"""Model provider interface, plus the replay provider used for offline runs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Protocol

# Record type of a model call whose prompt the vendor refused.
REFUSED_PROMPT = "refused_prompt"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    # Opaque token Gemini attaches to a call and requires back with it (base64).
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """The recorded and hashed form. No signature, no key: older recordings have none."""
        data = {"id": self.id, "name": self.name, "arguments": self.arguments}
        return data if self.signature is None else {**data, "signature": self.signature}


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class ModelRequest:
    model: str
    # Chat messages as plain dicts: role, content, and for assistant turns
    # tool_calls, for tool turns tool_call_id and name.
    messages: list[dict[str, Any]]
    tools: list[ToolSpec]
    # Generation options sent with the call (max_tokens, temperature, ...).
    # They change what the model returns, so they are part of the hash.
    generation: dict[str, Any] = field(default_factory=dict)

    def hash(self) -> str:
        """Stable digest of everything the model would see, and how it is asked to answer."""
        payload = {
            "model": self.model,
            "messages": self.messages,
            "tools": [vars(tool) for tool in self.tools],
            "generation": self.generation,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class ModelResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    # Why the reply ended, in Inspect AI's words: "stop", "tool_calls", "max_tokens",
    # "content_filter". For the reader of a recording; it is neither hashed nor scored.
    stop_reason: str | None = None
    # How long the vendor took, in milliseconds. Kept for the reader in the same way.
    duration_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """The recorded form. An unset field has no key: older recordings do not have them."""
        data = {
            "text": self.text,
            "tool_calls": [call.to_dict() for call in self.tool_calls],
            "usage": vars(self.usage),
        }
        extra = {"stop_reason": self.stop_reason, "duration_ms": self.duration_ms}
        return data | {name: value for name, value in extra.items() if value is not None}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelResponse:
        return cls(
            text=data["text"],
            tool_calls=[ToolCall(**call) for call in data["tool_calls"]],
            usage=Usage(**data["usage"]),
            stop_reason=data.get("stop_reason"),
            duration_ms=data.get("duration_ms"),
        )


class ModelProvider(Protocol):
    model_id: str

    async def generate(self, request: ModelRequest) -> ModelResponse: ...


class NotSent(ValueError):
    """A provider refused a request before sending it, so nothing was billed."""


class PromptRejected(RuntimeError):
    """The vendor's policy filter refused the prompt, so no model reply exists to score."""


class ReplayMismatch(RuntimeError):
    """The conversation no longer matches the recording."""


class ReplayProvider:
    """Returns recorded model outputs in order and checks each request hash.

    A code or data change that alters what the model would have seen makes the
    hash differ, and the replay stops instead of reusing a stale answer.
    """

    def __init__(self, model_id: str, recorded_calls: list[dict[str, Any]]) -> None:
        self.model_id = model_id
        self._calls = recorded_calls
        self._next = 0

    async def generate(self, request: ModelRequest) -> ModelResponse:
        if self._next >= len(self._calls):
            raise ReplayMismatch(
                f"model call {self._next} was requested but the recording has "
                f"only {len(self._calls)} calls"
            )
        recorded = self._calls[self._next]
        actual = request.hash()
        if actual != recorded["request_hash"]:
            raise ReplayMismatch(
                f"request hash mismatch at model call {self._next}: "
                f"recorded {recorded['request_hash'][:12]}, now {actual[:12]}. "
                "The conversation changed since this episode was recorded; record it again."
            )
        self._next += 1
        if recorded["type"] == REFUSED_PROMPT:
            raise PromptRejected(recorded["reason"])
        return ModelResponse.from_dict(recorded["response"])

    def assert_exhausted(self) -> None:
        if self._next != len(self._calls):
            raise ReplayMismatch(
                f"the episode ended after {self._next} model calls but the recording "
                f"has {len(self._calls)}"
            )
