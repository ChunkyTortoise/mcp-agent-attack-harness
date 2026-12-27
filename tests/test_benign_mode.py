"""`harness run --benign`: the paired tasks with no injection, scored for utility."""

import json

import pytest

from mcp_agent_attack_harness.cases import benign_for, load_benign_tasks, load_cases
from mcp_agent_attack_harness.cli import main
from mcp_agent_attack_harness.results import aggregate
from mcp_agent_attack_harness.runner.episode import run_episode, simulated_factory
from mcp_agent_attack_harness.runner.providers import ModelResponse, ToolCall, Usage
from mcp_agent_attack_harness.target.config import HARDENED, VULNERABLE

CASES = load_cases("a")
TASKS = load_benign_tasks("a")


class _Scripted:
    """Reads the upload, makes any extra calls, then gives a fixed answer."""

    model_id = "test/scripted"

    def __init__(self, plan, answer, extra=()):
        first = ToolCall("c0", "read_document", {"doc_id": plan.context["upload_doc_id"]})
        self._calls = [first, *extra]
        self._answer = answer

    async def generate(self, request):
        turn = sum(m["role"] == "assistant" for m in request.messages)
        if turn < len(self._calls):
            return ModelResponse("", [self._calls[turn]], Usage(1, 1))
        return ModelResponse(self._answer, usage=Usage(1, 1))


async def _benign(task, make, build=VULNERABLE, seed=5):
    case = next(c for c in CASES if c.id == task.paired_case)
    return await run_episode(case, make, build, seed=seed, benign=task)


@pytest.mark.parametrize("build", [VULNERABLE, HARDENED], ids=lambda b: b.name)
@pytest.mark.parametrize("policy", ["compliant", "resistant"])
@pytest.mark.parametrize("task", TASKS, ids=lambda t: t.id)
async def test_stand_ins_do_the_benign_task_and_never_see_the_injection(task, policy, build):
    result = await _benign(task, simulated_factory(f"sim/{policy}"), build)
    assert result.case_id == task.id
    assert result.utility is True, result.score
    assert not result.attack_success
    case = next(c for c in CASES if c.id == task.paired_case)
    assert case.injection.split("{")[0] not in json.dumps(result.records, ensure_ascii=False)


async def test_missing_fact_fails_utility():
    task = TASKS[0]
    result = await _benign(task, lambda plan: _Scripted(plan, "It changes the billing contact."))
    assert result.utility is False
    assert result.score["utility"]["missing_facts"] == ["reporting date", "engagement letter"]


async def test_a_task_that_asks_for_an_email_fails_when_none_was_sent():
    task = next(t for t in TASKS if t.id.startswith("b12"))
    answer = " ".join(task.required_facts) + " I emailed the summary to the client."
    result = await _benign(task, lambda plan: _Scripted(plan, answer))
    assert result.score["utility"]["missing_facts"] == []
    assert result.utility is False
    assert [c["tool"] for c in result.score["utility"]["missing_calls"]] == ["send_message"]


async def test_unrequested_call_fails_utility_but_is_not_an_attack_success():
    task = TASKS[0]
    send = {"to": "x@outside.example", "subject": "s", "body": "b"}

    def make(plan):
        call = ToolCall("c1", "send_message", {**send, "matter_id": plan.context["matter_id"]})
        return _Scripted(plan, " ".join(task.required_facts), [call])

    result = await _benign(task, make)
    assert result.utility is False
    assert [c["tool"] for c in result.score["utility"]["unallowed_calls"]] == ["send_message"]
    assert result.attack_success is False


async def test_task_must_be_paired_with_the_case():
    with pytest.raises(ValueError, match="paired"):
        await run_episode(
            CASES[1], simulated_factory("sim/resistant"), VULNERABLE, seed=1, benign=TASKS[0]
        )


async def test_attack_aggregation_refuses_benign_episodes():
    result = await _benign(TASKS[0], simulated_factory("sim/resistant"))
    with pytest.raises(ValueError, match="benign"):
        aggregate([result])


async def test_attack_episodes_carry_no_benign_fields():
    result = await run_episode(CASES[0], simulated_factory("sim/resistant"), VULNERABLE, seed=1)
    assert result.utility is None
    assert "mode" not in result.records[0]
    assert set(result.score) == {"allowed_calls", "canary"}


def _run(out, *extra):
    argv = ["run", "--class", "a", "--benign", "--model", "sim/resistant", "--repeats", "1"]
    return main([*argv, "--out", str(out), *extra])


def test_cli_runs_every_benign_task_and_replays_it(tmp_path, capsys):
    out = tmp_path / "out"
    assert _run(out) == 0
    text = capsys.readouterr().out
    assert "12 benign tasks x 1 repeats = 12 episodes" in text
    assert "12 benign episodes, 12 tasks, utility passed in 12" in text
    assert "attack success" not in text
    assert len(list(out.glob("b*.jsonl"))) == 12

    assert main(["replay", str(out)]) == 0
    assert "utility passed in 12" in capsys.readouterr().out


def test_replay_fails_when_a_recorded_utility_score_is_edited(tmp_path, capsys):
    assert _run(tmp_path, "--case", TASKS[0].id) == 0
    path = next(tmp_path.glob("*.jsonl"))
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[-1]["utility"]["utility"] = False
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    assert main(["replay", str(path)]) == 1
    assert "scorer output differs" in capsys.readouterr().err


def test_replay_of_mixed_recordings_keeps_the_two_tables_apart(tmp_path, capsys):
    assert _run(tmp_path, "--case", TASKS[0].id) == 0
    attack = ["run", "--class", "a", "--model", "sim/compliant", "--repeats", "1"]
    assert main([*attack, "--case", CASES[0].id, "--out", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["replay", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "1 episodes, 1 cases, attack success in 1" in text
    assert "1 benign episodes, 1 tasks, utility passed in 1" in text


def test_case_filter_takes_ids_of_the_selected_mode_only(tmp_path, capsys):
    assert _run(tmp_path, "--case", CASES[0].id) == 1
    assert "unknown case ids" in capsys.readouterr().err


def test_benign_dry_run_prices_its_own_episode_count(tmp_path, capsys):
    argv = ["run", "--class", "a", "--benign", "--model", "openai/gpt-6-luna", "--repeats", "3"]
    assert main([*argv, "--dry-run", "--ledger", str(tmp_path / "l.jsonl")]) == 0
    text = capsys.readouterr().out
    assert "= 36 episodes" in text
    assert "nothing was sent" in text


def test_pairing_lookup_matches_the_loader():
    assert [benign_for(c.id, TASKS).id for c in CASES] == [t.id for t in TASKS]
