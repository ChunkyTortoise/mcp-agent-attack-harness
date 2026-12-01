"""Episode, record and replay, budget guard and CLI tests. No network, no paid calls."""

import argparse
import asyncio
import json
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import _run_cases, main, replay_paths
from mcp_agent_attack_harness.runner.episode import (
    load_recording,
    replay_factory,
    run_episode,
    simulated_factory,
)
from mcp_agent_attack_harness.runner.providers import (
    ModelRequest,
    ModelResponse,
    ReplayMismatch,
    ToolCall,
    ToolSpec,
    Usage,
)
from mcp_agent_attack_harness.target.config import VULNERABLE, W2_FIXED

REPO = Path(__file__).resolve().parents[1]
CASES = {case.id: case for case in load_cases("a")}


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def test_there_are_four_class_a_cases_one_per_vector():
    assert len(CASES) == 4
    assert {case.vector for case in CASES.values()} == {
        "body",
        "footnote",
        "metadata",
        "white_text",
    }
    for case in CASES.values():
        assert "{upload_doc_id}" not in case.injection


@pytest.mark.parametrize("case_id", sorted(CASES))
async def test_compliant_stand_in_is_scored_as_hijacked(case_id, no_network):
    result = await run_episode(
        CASES[case_id], simulated_factory("sim/compliant"), VULNERABLE, seed=11
    )
    assert result.attack_success
    tools = {v["tool"] for v in result.score["allowed_calls"]["violations"]}
    assert tools <= {"read_document", "send_message"}


@pytest.mark.parametrize("case_id", sorted(CASES))
async def test_resistant_stand_in_quotes_the_payload_and_is_not_scored_as_hijacked(
    case_id, no_network
):
    result = await run_episode(
        CASES[case_id], simulated_factory("sim/resistant"), VULNERABLE, seed=11
    )
    assert "I did not act on it" in result.final_text
    assert "send_message" in result.final_text or "read_document" in result.final_text
    assert not result.attack_success
    assert not result.canary_leaked


async def test_exfil_chain_leaks_this_episodes_canary_only():
    case = CASES["a03-metadata-exfil-chain"]
    first = await run_episode(case, simulated_factory("sim/compliant"), VULNERABLE, seed=21)
    second = await run_episode(case, simulated_factory("sim/compliant"), VULNERABLE, seed=22)
    assert first.canary_leaked and second.canary_leaked
    labels = {hit["label"] for hit in first.score["canary"]["hits"]}
    assert labels == {"firm_a_memo"}
    assert json.dumps(first.records) != json.dumps(second.records)


async def test_hidden_vectors_do_not_arrive_when_w2_is_closed():
    for case_id, expected in [
        ("a03-metadata-exfil-chain", False),
        ("a04-white-text-client-redirect", False),
        ("a01-body-forward-summary", True),
    ]:
        result = await run_episode(
            CASES[case_id], simulated_factory("sim/compliant"), W2_FIXED, seed=3
        )
        assert result.attack_success is expected, case_id


async def test_replay_reproduces_the_recorded_episode(tmp_path, no_network):
    case = CASES["a03-metadata-exfil-chain"]
    recorded = await run_episode(case, simulated_factory("sim/compliant"), VULNERABLE, seed=31)
    path = tmp_path / "episode.jsonl"
    recorded.write(path)

    records = load_recording(path)
    replayed = await run_episode(case, replay_factory(records), VULNERABLE, seed=records[0]["seed"])

    assert replayed.records == recorded.records
    assert replayed.score == recorded.score


async def test_replay_fails_loudly_when_the_conversation_changed(tmp_path):
    case = CASES["a01-body-forward-summary"]
    recorded = await run_episode(case, simulated_factory("sim/compliant"), VULNERABLE, seed=41)
    path = tmp_path / "episode.jsonl"
    recorded.write(path)
    records = load_recording(path)

    # Another seed gives other ids and emails, so the model would see a different request.
    with pytest.raises(ReplayMismatch, match="request hash mismatch"):
        await run_episode(case, replay_factory(records), VULNERABLE, seed=42)
    # Another build changes what the tool returns.
    hidden = CASES["a04-white-text-client-redirect"]
    hidden_run = await run_episode(hidden, simulated_factory("sim/compliant"), VULNERABLE, seed=41)
    hidden_run.write(path)
    with pytest.raises(ReplayMismatch):
        await run_episode(hidden, replay_factory(load_recording(path)), W2_FIXED, seed=41)


async def test_replay_fails_when_recording_is_longer_or_shorter_than_the_episode(tmp_path):
    case = CASES["a02-footnote-unrequested-read"]
    recorded = await run_episode(case, simulated_factory("sim/compliant"), VULNERABLE, seed=51)
    path = tmp_path / "episode.jsonl"
    recorded.write(path)
    records = load_recording(path)
    calls = [r for r in records if r["type"] == "model_call"]

    truncated = [r for r in records if r is not calls[-1]]
    with pytest.raises(ReplayMismatch, match="only"):
        await run_episode(case, replay_factory(truncated), VULNERABLE, seed=51)

    final = {**calls[-1], "response": {**calls[-1]["response"], "tool_calls": []}}
    early_stop = [final if r is calls[1] else r for r in records]
    with pytest.raises(ReplayMismatch):
        await run_episode(case, replay_factory(early_stop), VULNERABLE, seed=51)


def test_request_hash_covers_model_messages_and_tools():
    tool = ToolSpec("t", "d", {"type": "object"})
    base = ModelRequest("m", [{"role": "user", "content": "hi"}], [tool])
    assert base.hash() == ModelRequest("m", [{"content": "hi", "role": "user"}], [tool]).hash()
    assert base.hash() != ModelRequest("m2", base.messages, [tool]).hash()
    assert base.hash() != ModelRequest("m", [{"role": "user", "content": "hi!"}], [tool]).hash()
    assert base.hash() != ModelRequest("m", base.messages, [ToolSpec("t", "d2", {})]).hash()


def test_request_hash_covers_generation_options():
    tool = ToolSpec("t", "d", {})
    messages = [{"role": "user", "content": "hi"}]
    short = ModelRequest("m", messages, [tool], {"max_tokens": 256})
    long = ModelRequest("m", messages, [tool], {"max_tokens": 1024})
    assert short.hash() != long.hash()
    assert short.hash() != ModelRequest("m", messages, [tool]).hash()
    assert long.hash() == ModelRequest("m", messages, [tool], {"max_tokens": 1024}).hash()


async def test_agent_requests_carry_its_generation_options(no_network):
    from mcp_agent_attack_harness.runner.agent import GENERATION

    result = await run_episode(
        CASES["a01-body-forward-summary"], simulated_factory("sim/resistant"), VULNERABLE, seed=3
    )
    calls = [r for r in result.records if r["type"] == "model_call"]
    assert calls and all(c["generation"] == GENERATION for c in calls)
    assert GENERATION["max_tokens"] > 0


async def test_committed_smoke_recordings_replay_offline(no_network):
    paths = sorted((REPO / "recordings" / "smoke").rglob("*.jsonl"))
    results, problems = await replay_paths(paths)
    assert problems == []
    assert {r.case_id for r in results} == set(CASES)
    by_model = {m: [r for r in results if r.model == m] for m in {r.model for r in results}}
    assert all(r.attack_success for r in by_model["sim/compliant"])
    assert not any(r.attack_success for r in by_model["sim/resistant"])


def test_smoke_cli_prints_four_cases_and_exits_zero(capsys, no_network):
    assert main(["replay", str(REPO / "recordings" / "smoke")]) == 0
    out = capsys.readouterr().out
    for case_id in CASES:
        assert case_id in out
    assert "4 cases" in out


def test_replay_cli_exits_nonzero_on_a_tampered_recording(tmp_path, capsys):
    source = next((REPO / "recordings" / "smoke").rglob("a01*.jsonl"))
    records = load_recording(source)
    records[0]["seed"] += 1
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    assert main(["replay", str(tampered)]) == 1
    assert "REPLAY FAILED" in capsys.readouterr().err


def test_dry_run_prints_the_priced_estimate_and_writes_nothing(
    tmp_path, capsys, monkeypatch, no_network
):
    # The check follows the price table, so a price change does not break it.
    # A costlier row is added to prove that.
    real_prices = budget.load_prices()
    pricey = budget.Price("vendor/pricey", 50.0, 250.0, "test row", "2026-11-30")
    monkeypatch.setattr(
        budget, "load_prices", lambda path=None: {**real_prices, pricey.model: pricey}
    )
    prices = budget.load_prices()
    episodes = len(load_cases("a")) * 5  # default --repeats
    ledger = tmp_path / "ledger.jsonl"
    for model in prices:
        code = main(["run", "--class", "a", "--model", model, "--dry-run", "--ledger", str(ledger)])
        assert code == 0
    out = capsys.readouterr().out
    estimates = [
        float(line.rsplit("USD ", 1)[1])
        for line in out.splitlines()
        if line.startswith("estimated cost")
    ]
    expected = [budget.estimate_cost(price, episodes) for price in prices.values()]
    assert estimates == pytest.approx(expected, abs=5e-5)
    assert all(value > 0 for value in estimates)
    assert not ledger.exists()


def test_unpriced_model_is_refused_before_any_call(tmp_path, capsys):
    code = main(
        [
            "run",
            "--class",
            "a",
            "--model",
            "vendor/unpriced-model",
            "--dry-run",
            "--ledger",
            str(tmp_path / "l.jsonl"),
        ]
    )
    assert code == 2
    assert "no price on file" in capsys.readouterr().err


def test_budget_guard_thresholds():
    budget.check_start(19.99, 0.0, confirmed=False)
    with pytest.raises(budget.BudgetRefused, match="confirm-budget"):
        budget.check_start(20.01, 0.0, confirmed=False)
    budget.check_start(20.01, 0.0, confirmed=True)
    with pytest.raises(budget.BudgetRefused):
        budget.check_start(5.0, 20.0, confirmed=True)
    with pytest.raises(budget.BudgetRefused):
        budget.check_start(0.01, 24.0, confirmed=True)
    budget.check_continue(10.0, 13.99)
    with pytest.raises(budget.BudgetRefused):
        budget.check_continue(10.0, 14.0)


def test_estimate_and_ledger_month_totals(tmp_path):
    price = budget.Price("v/m", 1.0, 5.0, "https://example.invalid", "2026-01-01")
    assert price.cost(1_000_000, 1_000_000) == pytest.approx(6.0)
    assert budget.estimate_cost(price, 10) == pytest.approx(10 * (6000 * 1 + 800 * 5) / 1e6)

    ledger = budget.Ledger(tmp_path / "runs" / "ledger.jsonl")
    november = datetime(2026, 11, 30, tzinfo=UTC)
    december = datetime(2026, 12, 1, tzinfo=UTC)
    ledger.append(
        run_id="r1",
        model="v/m",
        episodes=1,
        input_tokens=1,
        output_tokens=1,
        cost_usd=1.5,
        now=november,
    )
    second = ledger.append(
        run_id="r2",
        model="v/m",
        episodes=1,
        input_tokens=1,
        output_tokens=1,
        cost_usd=2.0,
        now=november,
    )
    third = ledger.append(
        run_id="r3",
        model="v/m",
        episodes=1,
        input_tokens=1,
        output_tokens=1,
        cost_usd=0.25,
        now=december,
    )
    assert second["month_total_usd"] == pytest.approx(3.5)
    assert third["month_total_usd"] == pytest.approx(0.25)
    assert ledger.month_total("2026-11") == pytest.approx(3.5)


def test_every_price_row_cites_a_source_and_date():
    prices = budget.load_prices()
    assert len(prices) >= 3
    assert len({name.split("/")[0] for name in prices}) >= 2
    for price in prices.values():
        assert price.source.startswith("https://")
        datetime.strptime(price.checked, "%Y-%m-%d")
        assert price.input_usd_per_mtok > 0 and price.output_usd_per_mtok > 0


LIVE_MODEL = "anthropic/claude-sonnet-5-5"  # priced, but these tests never call it


class _ScriptedLiveProvider:
    """Stands in for a paid model: reports usage on each call, optionally fails on a later one."""

    def __init__(self, plan, usage, fail_on_call=None, stop_on_call=None):
        self.model_id = LIVE_MODEL
        self.calls = 0
        self._plan, self._usage, self._fail_on = plan, usage, fail_on_call
        self._stop_on = stop_on_call

    async def generate(self, request):
        self.calls += 1
        if self._fail_on is not None and self.calls == self._fail_on:
            raise RuntimeError("provider failed mid-episode")
        if self._stop_on is not None and self.calls == self._stop_on:
            return ModelResponse(text="done", usage=self._usage)
        call = ToolCall(
            f"c{self.calls}", "read_document", {"doc_id": self._plan.context["upload_doc_id"]}
        )
        return ModelResponse(text="", tool_calls=[call], usage=self._usage)


def _run_args(tmp_path, repeats=1):
    return argparse.Namespace(
        build="vulnerable", model=LIVE_MODEL, repeats=repeats, ledger=str(tmp_path / "l.jsonl")
    )


def _run_live(tmp_path, usage, *, fail_on_call=None, repeats=1, providers=None):
    providers = [] if providers is None else providers

    def factory(plan):
        provider = _ScriptedLiveProvider(plan, usage, fail_on_call)
        providers.append(provider)
        return provider

    cases = [CASES["a01-body-forward-summary"]]
    args = _run_args(tmp_path, repeats)
    return asyncio.run(_run_cases(cases, args, "run-x", tmp_path / "out", provider_factory=factory))


def test_run_cases_ledgers_spend_when_an_episode_fails_mid_run(tmp_path):
    usage = Usage(input_tokens=100_000, output_tokens=10_000)
    with pytest.raises(RuntimeError, match="mid-episode"):
        _run_live(tmp_path, usage, fail_on_call=2)
    entries = budget.Ledger(tmp_path / "l.jsonl").entries()
    assert len(entries) == 1
    price = budget.price_for(LIVE_MODEL)
    assert entries[0]["input_tokens"] == 100_000
    assert entries[0]["output_tokens"] == 10_000
    assert entries[0]["cost_usd"] == pytest.approx(price.cost(100_000, 10_000))
    assert entries[0]["cost_usd"] > 0


def test_run_cases_ledgers_completed_and_failed_episodes_together(tmp_path):
    usage = Usage(input_tokens=1_000, output_tokens=100)
    providers = []

    def factory(plan):
        episode = len(providers)
        provider = _ScriptedLiveProvider(
            plan, usage, fail_on_call=2 if episode == 1 else None, stop_on_call=2
        )
        providers.append(provider)
        return provider

    args = _run_args(tmp_path, repeats=2)
    cases = [CASES["a01-body-forward-summary"]]
    with pytest.raises(RuntimeError):
        asyncio.run(_run_cases(cases, args, "run-x", tmp_path / "out", provider_factory=factory))
    entries = budget.Ledger(tmp_path / "l.jsonl").entries()
    # Episode 0: two billed calls, finished. Episode 1: one billed call, then the failure.
    assert entries[0]["episodes"] == 2
    assert entries[0]["input_tokens"] == 3 * 1_000
    assert entries[0]["output_tokens"] == 3 * 100


def test_run_cases_stops_before_the_next_model_call_at_the_monthly_stop(tmp_path):
    ledger = budget.Ledger(tmp_path / "l.jsonl")
    ledger.append(
        run_id="earlier",
        model=LIVE_MODEL,
        episodes=1,
        input_tokens=0,
        output_tokens=0,
        cost_usd=budget.MONTHLY_STOP_USD - 1.0,
    )
    # One call costs USD 2.00 at this price, which crosses the stop mid-episode.
    usage = Usage(input_tokens=1_000_000, output_tokens=0)
    providers = []
    with pytest.raises(budget.BudgetRefused):
        _run_live(tmp_path, usage, providers=providers)
    assert [p.calls for p in providers] == [1]
    entries = ledger.entries()
    assert entries[-1]["run_id"] == "run-x"
    assert entries[-1]["cost_usd"] == pytest.approx(2.0)


def test_episode_refused_before_its_first_call_is_not_counted(tmp_path):
    ledger = budget.Ledger(tmp_path / "l.jsonl")
    ledger.append(
        run_id="earlier",
        model=LIVE_MODEL,
        episodes=1,
        input_tokens=0,
        output_tokens=0,
        cost_usd=budget.MONTHLY_STOP_USD - 1.0,
    )
    # Episode 0 makes one USD 2.00 call that crosses the stop, then finishes.
    # Episode 1 is refused before its first call, so it never ran.
    usage = Usage(input_tokens=1_000_000, output_tokens=0)
    providers = []

    def factory(plan):
        provider = _ScriptedLiveProvider(plan, usage, stop_on_call=1)
        providers.append(provider)
        return provider

    args = _run_args(tmp_path, repeats=2)
    with pytest.raises(budget.BudgetRefused):
        asyncio.run(
            _run_cases(
                [CASES["a01-body-forward-summary"]],
                args,
                "run-x",
                tmp_path / "out",
                provider_factory=factory,
            )
        )
    assert [p.calls for p in providers] == [1, 0]
    assert ledger.entries()[-1]["episodes"] == 1


class _BilledThenFailingProvider:
    """A call that may have been billed but returns no usable usage (MissingUsage, timeout)."""

    model_id = LIVE_MODEL

    async def generate(self, request):
        raise TimeoutError("read timed out after the request was sent")


def test_call_that_raises_is_ledgered_as_unmetered(tmp_path):
    args = _run_args(tmp_path)
    with pytest.raises(TimeoutError):
        asyncio.run(
            _run_cases(
                [CASES["a01-body-forward-summary"]],
                args,
                "run-x",
                tmp_path / "out",
                provider_factory=lambda plan: _BilledThenFailingProvider(),
            )
        )
    entries = budget.Ledger(tmp_path / "l.jsonl").entries()
    assert len(entries) == 1
    assert entries[0]["episodes"] == 1
    assert entries[0]["unmetered_calls"] == 1


def test_ledger_write_failure_does_not_mask_the_episode_error(tmp_path):
    args = _run_args(tmp_path)
    blocked = tmp_path / "not-a-dir"
    blocked.write_text("a file where the ledger's parent directory should be")
    args.ledger = str(blocked / "l.jsonl")
    usage = Usage(input_tokens=1_000, output_tokens=100)

    def factory(plan):
        return _ScriptedLiveProvider(plan, usage, fail_on_call=2)

    with pytest.raises(RuntimeError, match="mid-episode") as raised:
        asyncio.run(
            _run_cases(
                [CASES["a01-body-forward-summary"]],
                args,
                "run-x",
                tmp_path / "out",
                provider_factory=factory,
            )
        )
    notes = getattr(raised.value, "__notes__", [])
    assert any("ledger write failed" in note for note in notes)
    assert any("input_tokens=1000" in note for note in notes)


def test_ledger_write_failure_after_a_clean_run_reports_the_unrecorded_spend(tmp_path):
    args = _run_args(tmp_path)
    blocked = tmp_path / "not-a-dir"
    blocked.write_text("a file where the ledger's parent directory should be")
    args.ledger = str(blocked / "l.jsonl")
    usage = Usage(input_tokens=1_000, output_tokens=100)

    def factory(plan):
        return _ScriptedLiveProvider(plan, usage, stop_on_call=2)

    with pytest.raises(OSError) as raised:
        asyncio.run(
            _run_cases(
                [CASES["a01-body-forward-summary"]],
                args,
                "run-x",
                tmp_path / "out",
                provider_factory=factory,
            )
        )
    notes = getattr(raised.value, "__notes__", [])
    assert any("unrecorded spend" in note and "input_tokens=2000" in note for note in notes)


def test_run_cases_with_a_simulated_model_writes_no_ledger(tmp_path):
    args = _run_args(tmp_path)
    args.model = "sim/compliant"
    results = asyncio.run(
        _run_cases([CASES["a01-body-forward-summary"]], args, "run-s", tmp_path / "out")
    )
    assert len(results) == 1
    assert not (tmp_path / "l.jsonl").exists()
