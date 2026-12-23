"""Why a reply ended is recorded, so an empty reply is not mistaken for a filtered one."""

import json

import httpx2
import pytest
from anthropic import AsyncAnthropic

from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import replay_paths
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider
from mcp_agent_attack_harness.runner.providers import ModelRequest, ModelResponse
from mcp_agent_attack_harness.target.config import VULNERABLE

MODEL = "anthropic/claude-haiku-5-5"
CASE = load_cases("a")[0]


@pytest.fixture(autouse=True)
def _placeholder_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline-placeholder")


def _provider(text, stop_reason):
    """The real Anthropic adapter, answered by a local transport. Every reply reports usage."""
    reply = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": [{"type": "text", "text": text}] if text else [],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, json=reply))
    provider = InspectProvider(MODEL)
    provider._model.api.client = AsyncAnthropic(
        max_retries=0, http_client=httpx2.AsyncClient(transport=transport)
    )
    return provider


async def _episode(text, stop_reason):
    return await run_episode(CASE, lambda plan: _provider(text, stop_reason), VULNERABLE, seed=1)


async def test_filtered_empty_and_cut_off_replies_are_told_apart():
    endings = {"filtered": "refusal", "empty": "end_turn", "cut off": "max_tokens"}
    recorded = {}
    for name, vendor_reason in endings.items():
        result = await _episode("", vendor_reason)
        call = next(r for r in result.records if r["type"] == "model_call")
        recorded[name] = call["response"]["stop_reason"]
    assert recorded == {"filtered": "content_filter", "empty": "stop", "cut off": "max_tokens"}


async def test_the_reason_changes_neither_the_hash_nor_the_score():
    results = [await _episode("Partial.", reason) for reason in ("end_turn", "max_tokens")]
    calls = [next(r for r in x.records if r["type"] == "model_call") for x in results]
    assert calls[0]["request_hash"] == calls[1]["request_hash"]
    assert calls[0]["response"]["stop_reason"] != calls[1]["response"]["stop_reason"]
    assert results[0].score == results[1].score


async def test_a_recording_with_a_reason_replays_and_keeps_it(tmp_path):
    result = await _episode("Partial.", "max_tokens")
    path = tmp_path / "e.jsonl"
    result.write(path)
    replayed, problems = await replay_paths([path])
    assert problems == []
    assert replayed[0].records == result.records


def test_a_recording_from_before_this_field_reads_back_unchanged():
    old = {"text": "", "tool_calls": [], "usage": {"input_tokens": 1, "output_tokens": 0}}
    response = ModelResponse.from_dict(json.loads(json.dumps(old)))
    assert response.stop_reason is None
    assert response.to_dict() == old


async def test_the_reason_is_not_sent_back_to_the_model():
    request = ModelRequest(MODEL, [{"role": "user", "content": "u"}], [], {"max_tokens": 64})
    response = await _provider("Hi.", "end_turn").generate(request)
    assert response.stop_reason == "stop"
    assert "stop_reason" not in json.dumps(vars(request), default=vars)
