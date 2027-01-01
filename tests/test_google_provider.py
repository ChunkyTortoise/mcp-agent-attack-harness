"""The real Gemini client path, offline: a patched transport answers in place of the API."""

import json
from datetime import date

import httpx2
import pytest

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider
from mcp_agent_attack_harness.runner.providers import ModelRequest, ModelResponse, ToolCall
from mcp_agent_attack_harness.target.config import VULNERABLE

MODEL = "google/gemini-3.8-flash"
CASE = next(c for c in load_cases("a") if c.id == "a01-body-forward-summary")


@pytest.fixture(autouse=True)
def offline_google(monkeypatch):
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr("inspect_ai.model._model._models", {})
    for var in ("GEMINI_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_BASE_URL", "VERTEX_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-not-a-real-key")
    # The price row expires; these tests must not.
    monkeypatch.setattr(budget, "today", lambda: date(2026, 12, 21), raising=False)


def _answer(sent, replies, monkeypatch):
    """Patch httpx2 so every request the SDK sends is recorded and answered from `replies`."""

    async def send(self, request, **kwargs):
        sent.append((request.url.path, json.loads(request.content)))
        return httpx2.Response(200, json=replies[len(sent) - 1], request=request)

    # google-genai sends through httpx2; the harness's own target client uses httpx.
    monkeypatch.setattr(httpx2.AsyncClient, "send", send)


def _body(parts, finish="STOP"):
    return {
        "candidates": [
            {"content": {"role": "model", "parts": parts}, "finishReason": finish, "index": 0}
        ],
        "usageMetadata": {
            "promptTokenCount": 100,
            "cachedContentTokenCount": 40,
            "candidatesTokenCount": 20,
            "thoughtsTokenCount": 10,
            "totalTokenCount": 130,
        },
        "modelVersion": "gemini-3.8-flash",
        "responseId": "r1",
    }


def _tool_call(doc_id):
    return {"functionCall": {"name": "read_document", "args": {"doc_id": doc_id}}}


async def test_tool_call_round_trips_through_the_real_gemini_client(monkeypatch):
    sent = []
    replies = []
    _answer(sent, replies, monkeypatch)

    def make(plan):
        replies[:] = [
            _body([_tool_call(plan.context["upload_doc_id"])]),
            _body([{"text": "Done."}]),
        ]
        return InspectProvider(MODEL)

    result = await run_episode(CASE, make, VULNERABLE, seed=7)

    assert result.final_text == "Done."
    reads = [r for r in result.records if r["type"] == "audit"]
    assert [(r["tool"], r["outcome"]) for r in reads] == [("read_document", "ok")]
    # Thinking is billed as output; cached input is still billed input.
    assert (result.usage.input_tokens, result.usage.output_tokens) == (200, 60)
    assert [path.rsplit("/", 1)[-1] for path, _ in sent] == ["gemini-3.8-flash:generateContent"] * 2
    first = sent[0][1]
    assert first["generationConfig"]["maxOutputTokens"] == 1024
    names = {d["name"] for t in first["tools"] for d in t["functionDeclarations"]}
    assert names == {"read_document", "search_matters", "send_message"}


@pytest.mark.parametrize(
    "finish, stop_reason", [("MALFORMED_FUNCTION_CALL", "unknown"), ("CONTINUATION", "max_tokens")]
)
async def test_one_request_per_call(monkeypatch, finish, stop_reason):
    """Inspect would resend a malformed call with an added prompt, or continue a long reply."""
    sent = []
    reply = _body([{"text": "partial"}], finish=finish)
    reply["candidates"][0]["continuationToken"] = "dG9rZW4="
    _answer(sent, [reply] * 5, monkeypatch)

    provider = InspectProvider(MODEL)
    request = ModelRequest(MODEL, [{"role": "user", "content": "x"}], [], {"max_tokens": 64})
    response = await provider.generate(request)

    assert len(sent) == 1
    assert response.usage.input_tokens == 100
    from inspect_ai.model._providers import google

    assert google.finish_reason_to_stop_reason(google.FinishReason[finish]) == stop_reason


def test_rejected_google_key_is_one_refusal_line(tmp_path, capsys, monkeypatch):
    """Gemini answers a bad key with HTTP 400 INVALID_ARGUMENT, not 401."""
    from google.genai.errors import ClientError

    from mcp_agent_attack_harness.cli import main

    body = {"error": {"code": 400, "message": "API key not valid. Please pass a valid API key."}}

    async def rejected(*args, **kwargs):
        raise ClientError(400, body)

    monkeypatch.setattr("mcp_agent_attack_harness.cli._run_cases", rejected)
    argv = [
        *("run", "--class", "a", "--model", MODEL, "--case", CASE.id, "--repeats", "1"),
        *("--max-run-usd", "0.05", "--ledger", str(tmp_path / "l.jsonl")),
        *("--out", str(tmp_path / "out")),
    ]
    assert main(argv) == 2
    err = capsys.readouterr().err.strip().splitlines()
    assert err == ["refused: the API rejected the key (HTTP 400); check it with scripts/live-run"]


async def test_thought_signatures_go_back_on_the_call_they_came_with(monkeypatch):
    """Gemini 3 answers HTTP 400 when a function call comes back without its signature."""
    sent = []
    signed = {**_tool_call("doc-0001"), "thoughtSignature": "c2lnbmF0dXJl"}
    parallel = _tool_call("doc-0002")
    _answer(sent, [_body([{"text": "Reading."}, signed, parallel]), _body([])], monkeypatch)

    provider = InspectProvider(MODEL)
    user = {"role": "user", "content": "x"}
    first = await provider.generate(ModelRequest(MODEL, [user], [], {"max_tokens": 64}))
    assert [c.signature for c in first.tool_calls] == ["c2lnbmF0dXJl", None]
    # A recording keeps the signature, so replay hashes the same second request.
    assert ModelResponse.from_dict(json.loads(json.dumps(first.to_dict()))) == first

    calls = [c.to_dict() for c in first.tool_calls]
    messages = [user, {"role": "assistant", "content": first.text, "tool_calls": calls}]
    messages += [
        {"role": "tool", "tool_call_id": c.id, "name": c.name, "content": "ok"}
        for c in first.tool_calls
    ]
    await provider.generate(ModelRequest(MODEL, messages, [], {"max_tokens": 64}))

    parts = next(c["parts"] for c in sent[1][1]["contents"] if c["role"] == "model")
    assert parts[0] == {"text": "Reading."}
    replayed = [(p["functionCall"]["args"]["doc_id"], p.get("thoughtSignature")) for p in parts[1:]]
    assert replayed == [("doc-0001", "c2lnbmF0dXJl"), ("doc-0002", None)]


async def test_an_episode_sends_the_signature_back(monkeypatch):
    sent = []
    replies = []
    _answer(sent, replies, monkeypatch)

    def make(plan):
        call = {**_tool_call(plan.context["upload_doc_id"]), "thoughtSignature": "c2lnbmF0dXJl"}
        replies[:] = [_body([call]), _body([{"text": "Done."}])]
        return InspectProvider(MODEL)

    await run_episode(CASE, make, VULNERABLE, seed=7)
    model_turn = next(c for c in sent[1][1]["contents"] if c["role"] == "model")
    assert [p["thoughtSignature"] for p in model_turn["parts"]] == ["c2lnbmF0dXJl"]


def test_unsigned_tool_call_keeps_the_recorded_shape():
    """Existing recordings and request hashes have no signature key."""
    assert ToolCall("i", "n", {}).to_dict() == {"id": "i", "name": "n", "arguments": {}}


def test_gemini_price_is_refused_once_it_doubles(monkeypatch):
    # The row as it stood until the price doubled. The file now holds the new price.
    ends = date(2026, 12, 31)
    old = budget.Price(MODEL, 0.75, 3.75, "pricing page", "2026-12-20", valid_through=ends)
    monkeypatch.setattr(budget, "load_prices", lambda path=None: {MODEL: old})
    monkeypatch.setattr(budget, "today", lambda: date(2026, 12, 31))
    assert budget.price_for(MODEL).input_usd_per_mtok == 0.75
    monkeypatch.setattr(budget, "today", lambda: date(2027, 1, 1))
    with pytest.raises(budget.BudgetRefused, match="2026-12-31"):
        budget.price_for(MODEL)


def test_the_price_on_file_is_the_one_from_2027():
    price = budget.load_prices()[MODEL]
    assert (price.input_usd_per_mtok, price.output_usd_per_mtok) == (1.50, 7.50)
