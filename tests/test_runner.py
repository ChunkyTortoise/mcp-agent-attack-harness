"""Episode, record and replay, budget guard and CLI tests. No network, no paid calls."""

import json
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import main, replay_paths
from mcp_agent_attack_harness.runner.episode import (
    load_recording,
    replay_factory,
    run_episode,
    simulated_factory,
)
from mcp_agent_attack_harness.runner.providers import ModelRequest, ReplayMismatch, ToolSpec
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


def test_dry_run_prints_an_estimate_under_one_dollar_and_writes_nothing(
    tmp_path, capsys, no_network
):
    ledger = tmp_path / "ledger.jsonl"
    for model in budget.load_prices():
        code = main(["run", "--class", "a", "--model", model, "--dry-run", "--ledger", str(ledger)])
        assert code == 0
    out = capsys.readouterr().out
    estimates = [
        float(line.rsplit("USD ", 1)[1])
        for line in out.splitlines()
        if line.startswith("estimated cost")
    ]
    assert len(estimates) == len(budget.load_prices())
    assert all(0 < value < 1 for value in estimates)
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
