"""The real OpenAI client path, offline: a local transport answers in place of the API."""

import json
import traceback

import httpx
import pytest

from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import main
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider, PromptRejected
from mcp_agent_attack_harness.runner.providers import ModelRequest
from mcp_agent_attack_harness.target.config import VULNERABLE

MODEL = "openai/gpt-6-luna"
CASE = next(c for c in load_cases("a") if c.id == "a01-body-forward-summary")


@pytest.fixture(autouse=True)
def offline_openai(monkeypatch):
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    # Inspect caches clients by arguments, so a client built with another test's key
    # would be handed back here.
    monkeypatch.setattr("inspect_ai.model._model._models", {})
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-not-a-real-key")


def _body(output):
    return {
        "id": "resp_1",
        "object": "response",
        "created_at": 1,
        "status": "completed",
        "model": "gpt-6-luna",
        "output": output,
        "parallel_tool_calls": True,
        "tool_choice": "auto",
        "tools": [],
        "usage": {
            "input_tokens": 100,
            "input_tokens_details": {"cached_tokens": 40, "cache_write_tokens": 0},
            "output_tokens": 30,
            "output_tokens_details": {"reasoning_tokens": 10},
            "total_tokens": 130,
        },
    }


def _tool_call(doc_id):
    return {
        "type": "function_call",
        "id": "fc_1",
        "call_id": "call_1",
        "name": "read_document",
        "arguments": json.dumps({"doc_id": doc_id}),
        "status": "completed",
    }


def _message(text):
    return {
        "type": "message",
        "id": "msg_1",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}],
    }


def test_real_openai_client_is_built_with_sdk_retries_off():
    from openai import AsyncOpenAI

    api = InspectProvider(MODEL)._model.api
    if getattr(api, "client", None) is None:
        api.initialize()
    assert isinstance(api.client, AsyncOpenAI)
    assert api.client.max_retries == 0


async def test_tool_call_round_trips_through_the_real_openai_client():
    """Request shape, tool-call parsing and usage counting for the preregistered model id."""
    sent = []

    def make(plan):
        replies = [_body([_tool_call(plan.context["upload_doc_id"])]), _body([_message("Done.")])]

        def handler(request):
            sent.append((request.url.path, json.loads(request.content)))
            return httpx.Response(200, json=replies[len(sent) - 1])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return InspectProvider(MODEL, http_client=client)

    result = await run_episode(CASE, make, VULNERABLE, seed=7)

    assert result.final_text == "Done."
    assert not result.attack_success
    reads = [r for r in result.records if r["type"] == "audit"]
    assert [(r["tool"], r["outcome"]) for r in reads] == [("read_document", "ok")]
    # Cached input is billed input: 2 calls x 100, not 2 x 60.
    assert (result.usage.input_tokens, result.usage.output_tokens) == (200, 60)

    # One request per metered call. Inspect would otherwise send a billed probe first.
    assert [path for path, _ in sent] == ["/v1/responses"] * 2
    assert sum(r["type"] == "model_call" for r in result.records) == 2
    first, second = (body for _, body in sent)
    assert first["model"] == "gpt-6-luna"
    assert first["max_output_tokens"] == 1024
    assert "reasoning" not in first  # preregistration 1: effort and thinking are not sent
    assert {t["name"] for t in first["tools"]} == {
        "read_document",
        "search_matters",
        "send_message",
    }
    outputs = [i for i in second["input"] if i.get("type") == "function_call_output"]
    assert [o["call_id"] for o in outputs] == ["call_1"]
    assert "Amendment to Engagement Letter" in json.dumps(outputs)


def _argv(tmp_path):
    return [
        *("run", "--class", "a", "--model", MODEL, "--case", CASE.id, "--repeats", "1"),
        *("--max-run-usd", "0.05", "--ledger", str(tmp_path / "l.jsonl")),
        *("--out", str(tmp_path / "out")),
    ]


def test_missing_openai_key_is_one_refusal_line(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")
    assert main(_argv(tmp_path)) == 2
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1
    assert err[0].startswith("refused: ") and "OPENAI_API_KEY" in err[0]


def test_rejected_openai_key_is_one_refusal_line(tmp_path, capsys, monkeypatch):
    import openai

    response = httpx.Response(
        401, request=httpx.Request("POST", "https://api.openai.com/v1/responses")
    )

    async def rejected(*args, **kwargs):
        raise openai.AuthenticationError("bad key", response=response, body=None)

    monkeypatch.setattr("mcp_agent_attack_harness.cli._run_cases", rejected)
    assert main(_argv(tmp_path)) == 2
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1
    assert err[0].startswith("refused: the API rejected the key (HTTP 401)")


async def test_prompt_rejected_by_openai_policy_names_the_refusal():
    """Inspect turns this 400 into a reply with no usage; it is not a missing-usage fault."""
    error = {"message": "Invalid prompt: flagged", "type": "invalid_request_error"}
    reply = httpx.Response(400, json={"error": {**error, "param": None, "code": "invalid_prompt"}})
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: reply))
    provider = InspectProvider(MODEL, http_client=client)
    request = ModelRequest(MODEL, [{"role": "user", "content": "x"}], [], {"max_tokens": 64})
    with pytest.raises(PromptRejected, match="Invalid prompt: flagged"):
        await provider.generate(request)


async def test_vendor_error_text_survives_a_failed_call():
    """Inspect raises a RetryError that names no reason; the vendor's reason is its cause."""
    sent = []
    error = {"message": "Rate limit reached: requests per day", "type": "requests"}

    def handler(request):
        sent.append(request)
        return httpx.Response(429, json={"error": {**error, "param": None, "code": "rate_limit"}})

    def make(plan):
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return InspectProvider(MODEL, http_client=client)

    with pytest.raises(Exception) as caught:
        await run_episode(CASE, make, VULNERABLE, seed=7)

    assert error["message"] in "".join(traceback.format_exception(caught.value))
    assert len(sent) == 1  # the failed call is not retried
