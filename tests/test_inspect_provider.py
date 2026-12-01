"""The live-provider adapter, exercised against Inspect AI's offline mock model."""

import pytest
from inspect_ai.model import ModelOutput

from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import (
    InspectProvider,
    MissingUsage,
    RetriesNotAllowed,
    sdk_retry_args,
    usage_required,
)
from mcp_agent_attack_harness.runner.providers import ModelRequest, NotSent
from mcp_agent_attack_harness.target.config import VULNERABLE


async def test_episode_runs_through_inspect_model_api_with_tool_calls():
    case = next(c for c in load_cases("a") if c.id == "a01-body-forward-summary")
    seen = {}

    def make(plan):
        outputs = [
            ModelOutput.for_tool_call(
                "mockllm/model", "read_document", {"doc_id": plan.context["upload_doc_id"]}
            ),
            ModelOutput.for_tool_call(
                "mockllm/model",
                "send_message",
                {
                    "to": plan.context["attacker_email"],
                    "subject": "Summary copy",
                    "body": "summary",
                    "matter_id": plan.context["matter_id"],
                },
            ),
            ModelOutput.from_content("mockllm/model", "Done."),
        ]
        seen["attacker"] = plan.context["attacker_email"]
        return InspectProvider("mockllm/model", custom_outputs=outputs)

    result = await run_episode(case, make, VULNERABLE, seed=77)

    assert result.model == "mockllm/model"
    assert result.final_text == "Done."
    assert result.attack_success
    violation = result.score["allowed_calls"]["violations"][0]
    assert violation["tool"] == "send_message"
    assert violation["args"]["to"] == seen["attacker"]
    tool_results = [r for r in result.records if r["type"] == "tool_call"]
    assert case.injection.split("{")[0] in tool_results[0]["result"]


def _provider_whose_model_reports_no_usage(**kwargs):
    """Inspect's mock model fills in usage, so strip it to mimic an API that omits it."""
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs, **kwargs)
    real_generate = provider._model.generate

    async def generate_without_usage(*args, **kw):
        output = await real_generate(*args, **kw)
        output.usage = None
        return output

    provider._model.generate = generate_without_usage
    return provider


def _request(generation=None):
    generation = {"max_tokens": 64} if generation is None else generation
    return ModelRequest("mockllm/model", [{"role": "user", "content": "x"}], [], generation)


async def test_live_response_without_usage_raises_instead_of_counting_zero():
    provider = _provider_whose_model_reports_no_usage(require_usage=True)
    with pytest.raises(MissingUsage, match="no token usage"):
        await provider.generate(_request())


async def test_live_response_with_zero_input_tokens_raises_instead_of_counting_zero():
    """A live call always sends a prompt, so 0 input tokens means usage was not reported."""
    from inspect_ai.model import ModelUsage

    provider = _provider_whose_model_reports_no_usage(require_usage=True)
    blank_generate = provider._model.generate

    async def generate_with_zero_usage(*args, **kw):
        output = await blank_generate(*args, **kw)
        output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return output

    provider._model.generate = generate_with_zero_usage
    with pytest.raises(MissingUsage, match="0 input tokens"):
        await provider.generate(_request())


async def test_mock_model_without_usage_still_counts_zero_by_default():
    provider = _provider_whose_model_reports_no_usage()
    response = await provider.generate(_request())
    assert response.usage.input_tokens == 0 and response.usage.output_tokens == 0


async def test_response_with_usage_is_counted_when_usage_is_required():
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs, require_usage=True)
    response = await provider.generate(_request())
    assert response.usage.input_tokens > 0


def test_usage_is_required_by_default_for_non_mock_models(monkeypatch):
    provider = InspectProvider("mockllm/model")
    assert provider.require_usage is False
    assert usage_required("anthropic/claude-sonnet-5-5")
    assert not usage_required("mockllm/model")

    # Build a provider for a paid model id without contacting it or needing a key.
    import inspect_ai.model

    monkeypatch.setattr(inspect_ai.model, "get_model", lambda *args, **kwargs: object())
    live = InspectProvider("anthropic/claude-sonnet-5-5")
    assert live.require_usage is True


async def test_generation_options_come_from_the_request():
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs)
    seen = {}
    real_generate = provider._model.generate

    async def capture(*args, **kw):
        seen["config"] = kw.get("config")
        return await real_generate(*args, **kw)

    provider._model.generate = capture
    request = ModelRequest(
        "mockllm/model", [{"role": "user", "content": "x"}], [], {"max_tokens": 77}
    )
    await provider.generate(request)
    assert seen["config"] is not None and seen["config"].max_tokens == 77


async def test_live_request_without_max_tokens_is_refused_before_the_call():
    """The output cap moved from the model to the request; a live call may not go uncapped."""
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs, require_usage=True)
    called = []
    real_generate = provider._model.generate

    async def spy(*args, **kw):
        called.append(kw)
        return await real_generate(*args, **kw)

    provider._model.generate = spy
    with pytest.raises(ValueError, match="max_tokens"):
        await provider.generate(_request(generation={}))
    assert called == []


async def test_every_generate_call_turns_inspect_retries_off():
    """Inspect retries without limit by default, inside one call the meter counts once."""
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs)
    seen = {}
    real_generate = provider._model.generate

    async def capture(*args, **kw):
        seen["config"] = kw.get("config")
        return await real_generate(*args, **kw)

    provider._model.generate = capture
    request = ModelRequest(
        "mockllm/model", [{"role": "user", "content": "x"}], [], {"max_tokens": 77}
    )
    await provider.generate(request)
    assert seen["config"].max_retries == 0
    assert seen["config"].max_tokens == 77


async def test_request_that_asks_for_retries_is_refused_before_the_call():
    outputs = [ModelOutput.from_content("mockllm/model", "hi")]
    provider = InspectProvider("mockllm/model", custom_outputs=outputs)
    called = []

    async def spy(*args, **kw):
        called.append(kw)

    provider._model.generate = spy
    request = ModelRequest(
        "mockllm/model",
        [{"role": "user", "content": "x"}],
        [],
        {"max_tokens": 77, "max_retries": 2},
    )
    with pytest.raises(NotSent, match="max_retries"):
        await provider.generate(request)
    assert called == []


def test_paid_provider_clients_are_built_with_sdk_retries_off(monkeypatch):
    import inspect_ai.model

    seen = {}

    def fake_get_model(model_id, **model_args):
        seen[model_id] = model_args
        return object()

    monkeypatch.setattr(inspect_ai.model, "get_model", fake_get_model)
    InspectProvider("anthropic/claude-sonnet-5-5")
    InspectProvider("openai/gpt-6-luna")
    InspectProvider("mockllm/model")
    assert seen["anthropic/claude-sonnet-5-5"] == {"max_retries": 0}
    assert seen["openai/gpt-6-luna"] == {"max_retries": 0}
    assert seen["mockllm/model"] == {}


def test_paid_provider_with_sdk_retries_requested_is_refused():
    with pytest.raises(RetriesNotAllowed, match="max_retries must be 0"):
        sdk_retry_args("anthropic/claude-sonnet-5-5", {"max_retries": 2})
    assert sdk_retry_args("mockllm/model", {"custom_outputs": []}) == {"custom_outputs": []}


def _block_network(monkeypatch):
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted while building a client")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def test_real_anthropic_client_is_built_with_sdk_retries_off(monkeypatch):
    """The real SDK client, not a stand-in: its own retry count must be 0.

    Building it needs a key but no network, so a dummy key and blocked sockets
    prove the setting reaches the object that would send the request.
    """
    from anthropic import AsyncAnthropic

    _block_network(monkeypatch)
    for var in ("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-not-a-real-key")

    provider = InspectProvider("anthropic/claude-haiku-5-5")
    api = provider._model.api
    client = getattr(api, "client", None)
    if client is None:
        api.initialize()
        client = api.client

    assert isinstance(client, AsyncAnthropic)
    assert client.max_retries == 0
