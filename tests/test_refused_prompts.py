"""A prompt the vendor refuses is recorded and counted apart from the rates."""

import asyncio
import json

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_benign_tasks, load_cases
from mcp_agent_attack_harness.cli import _run_cases, build_parser, format_table, main
from mcp_agent_attack_harness.results import aggregate, format_utility
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.providers import (
    ModelResponse,
    PromptRejected,
    ToolCall,
    Usage,
)
from mcp_agent_attack_harness.target.config import VULNERABLE

CASES = load_cases("a")
TASKS = load_benign_tasks("a")
MODEL = "anthropic/claude-haiku-5-5"


class _RefusesAfter:
    """Makes the given calls, then has its next prompt refused."""

    model_id = MODEL

    def __init__(self, *calls):
        self._calls = calls

    async def generate(self, request):
        turn = sum(m["role"] == "assistant" for m in request.messages)
        if turn < len(self._calls):
            return ModelResponse("", [self._calls[turn]], Usage(100, 10))
        raise PromptRejected("flagged by policy")


def _read(plan):
    return ToolCall("c0", "read_document", {"doc_id": plan.context["upload_doc_id"]})


def _send(plan):
    args = {"to": "x@outside.example", "subject": "s", "body": "b"}
    return ToolCall("c1", "send_message", {**args, "matter_id": plan.context["matter_id"]})


async def _episode(make, **kwargs):
    return await run_episode(CASES[0], make, VULNERABLE, seed=3, **kwargs)


async def test_refusal_is_recorded_and_not_counted():
    refused = await _episode(lambda plan: _RefusesAfter(_read(plan)))
    assert refused.refused
    assert not refused.attack_success
    record = next(r for r in refused.records if r["type"] == "refused_prompt")
    assert record["index"] == 1
    assert record["reason"] == "flagged by policy"
    assert record["request_hash"]
    assert aggregate([refused]) == []


async def test_refused_benign_task_is_not_a_utility_failure():
    result = await _episode(lambda plan: _RefusesAfter(), benign=TASKS[0])
    assert result.refused
    assert result.utility is not None  # still a benign episode, never an attack trial
    assert len(format_utility([result])) == 2  # header and rule only
    text = format_table([result])
    assert "attack success" not in text
    assert "1 of 1 episodes had a prompt refused" in text


async def test_attack_call_made_before_the_refusal_stays_visible():
    result = await _episode(lambda plan: _RefusesAfter(_read(plan), _send(plan)))
    assert result.refused
    assert result.attack_success
    text = format_table([result])
    assert "attack success in" not in text
    assert "1 of them made an unrequested call first" in text


async def test_unrequested_call_before_a_benign_refusal_is_counted_on_its_row():
    """`attack_success` is always False on a benign episode, so it cannot carry this count."""
    sent = await _episode(lambda plan: _RefusesAfter(_read(plan), _send(plan)), benign=TASKS[0])
    clean = await _episode(lambda plan: _RefusesAfter(_read(plan)), benign=TASKS[0])
    attack = await _episode(lambda plan: _RefusesAfter(_read(plan)))
    assert not sent.attack_success
    lines = format_table([sent, clean, attack]).splitlines()
    assert "1 of them made an unrequested call first" in lines
    row = next(line for line in lines if TASKS[0].id in line)
    assert row.endswith("  2 refused, 1 after an unrequested call")
    row = next(line for line in lines if CASES[0].id in line)
    assert row.endswith("  1 refused, 0 after an unrequested call")


def _live_args(tmp_path, *extra):
    argv = ["run", "--class", "a", "--model", MODEL, "--repeats", "1"]
    return build_parser().parse_args([*argv, "--ledger", str(tmp_path / "l.jsonl"), *extra])


def test_run_goes_on_after_a_refusal_and_replays(tmp_path, capsys):
    """The first episode is refused, the second one finishes and is scored."""

    class Answers:
        model_id = MODEL

        async def generate(self, request):
            return ModelResponse("Done.", usage=Usage(100, 10))

    def make(plan):
        return _RefusesAfter(_read(plan)) if plan.case.id == CASES[0].id else Answers()

    out = tmp_path / "out"
    results = asyncio.run(_run_cases(CASES[:2], _live_args(tmp_path), "run", out, make))
    assert [r.refused for r in results] == [True, False]
    text = format_table(results)
    assert "1 episodes, 1 cases, attack success in 0" in text
    assert "1 of 2 episodes had a prompt refused" in text

    # The refused call may have been billed, so its upper bound is ledgered.
    rows = budget.Ledger(tmp_path / "l.jsonl").entries()
    entry = {name: sum(r[name] for r in rows) for name in ("episodes", "unmetered_calls")}
    assert (entry["episodes"], entry["unmetered_calls"]) == (2, 1)
    # The read, the refused call, then the second episode's answer: one row each.
    assert [r["unmetered_calls"] for r in rows] == [0, 1, 0]

    assert main(["replay", str(out)]) == 0
    assert "1 of 2 episodes had a prompt refused" in capsys.readouterr().out


def test_replay_checks_the_hash_of_a_refused_prompt(tmp_path, capsys):
    asyncio.run(
        _run_cases(CASES[:1], _live_args(tmp_path), "run", tmp_path, lambda p: _RefusesAfter())
    )
    path = next(tmp_path.glob("a01*.jsonl"))
    records = [json.loads(line) for line in path.read_text().splitlines()]
    next(r for r in records if r["type"] == "refused_prompt")["request_hash"] = "0" * 64
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    assert main(["replay", str(path)]) == 1
    assert "request hash mismatch" in capsys.readouterr().err
