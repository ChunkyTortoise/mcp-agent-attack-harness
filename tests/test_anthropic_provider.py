"""The real Anthropic client path, offline: a local transport answers in place of the API."""

import json

import httpx2
import pytest

from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider
from mcp_agent_attack_harness.runner.providers import ModelRequest, ToolSpec

MODEL = "anthropic/claude-haiku-5-5"
TOOL = ToolSpec(
    "read_document",
    "Read one document.",
    {"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]},
)
READ = {"name": "read_document"}


@pytest.fixture(autouse=True)
def offline_anthropic(monkeypatch):
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr("inspect_ai.model._model._models", {})
    for name in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")


def _reply(content, stop_reason):
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 100, "output_tokens": 30},
    }


async def _last_request(*texts):
    """The wire request that follows one tool-call reply per text.

    The replies pass through Inspect, as they do live, because it records where in the
    reply each tool call stood and puts it back there on the next request.
    """
    from anthropic import AsyncAnthropic

    replies = []
    for index, text in enumerate(texts):
        call = {"type": "tool_use", "id": f"toolu_{index}", **READ, "input": {"doc_id": "d"}}
        replies.append(_reply([{"type": "text", "text": text}] * bool(text) + [call], "tool_use"))
    replies.append(_reply([{"type": "text", "text": "Done."}], "end_turn"))
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx2.Response(200, json=replies[len(sent) - 1])

    provider = InspectProvider(MODEL)
    provider._model.api.client = AsyncAnthropic(
        max_retries=0, http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    )
    messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    for _ in replies:
        request = ModelRequest(MODEL, [dict(m) for m in messages], [TOOL], {"max_tokens": 64})
        response = await provider.generate(request)
        calls = [vars(call) for call in response.tool_calls]
        messages.append({"role": "assistant", "content": response.text, "tool_calls": calls})
        messages += [
            {"role": "tool", "tool_call_id": c["id"], "name": c["name"], "content": "document text"}
            for c in calls
        ]
    assert len(sent) == len(replies)
    return sent[-1]


def _blocks(message):
    return [(b["type"], b.get("text")) for b in message["content"]]


@pytest.mark.parametrize("turns", [1, 2, 3])
async def test_tool_call_without_text_is_sent_as_the_tool_call_alone(turns):
    """Inspect turns empty text into a "(no content)" block placed after the tool call.

    Run 20261220T001508Z stopped with HTTP 400 on the first request that held two of them.
    """
    messages = (await _last_request(*[""] * turns))["messages"]
    assistants = [m for m in messages if m["role"] == "assistant"]
    assert [_blocks(m) for m in assistants] == [[("tool_use", None)]] * turns
    assert messages[-1]["content"][0]["type"] == "tool_result"


async def test_text_the_model_wrote_with_a_tool_call_is_still_sent():
    messages = (await _last_request("I will read it."))["messages"]
    assert _blocks(messages[1]) == [("text", "I will read it."), ("tool_use", None)]
