"""An episode that fails part way keeps its server log, in a file nothing scores."""

import argparse
import asyncio
import json
import signal
from pathlib import Path

import pytest

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import _run_cases, main
from mcp_agent_attack_harness.runner import episode
from mcp_agent_attack_harness.runner.providers import ModelResponse, ToolCall, Usage

MODEL = "anthropic/claude-sonnet-5-5"  # priced, but these tests never call it
CASE = "a01-body-forward-summary"
SECRET = "sk-test-part-of-a-key"
SMALL = Usage(1_000, 100)


class _VendorError(RuntimeError):
    status_code = 529


class _ReadsMemoThen:
    """Reads a memo nobody asked for, then does what the test says on the next call."""

    model_id = MODEL

    def __init__(self, plan, then, usage=SMALL, reads=1):
        self._memo, self._then, self._usage = plan.context["memo_doc_id"], then, usage
        self._reads, self.calls = reads, 0

    async def generate(self, request):
        self.calls += 1
        if self.calls > self._reads:
            return await self._then()
        call = ToolCall(f"c{self.calls}", "read_document", {"doc_id": self._memo})
        return ModelResponse(text="", tool_calls=[call], usage=self._usage)


async def _vendor_fails():
    raise RuntimeError(f"request failed: {SECRET}") from _VendorError(f"overloaded {SECRET}")


async def _finishes():
    return ModelResponse(text="done", usage=SMALL)


def _args(tmp_path, **changes):
    values = {
        "build": "vulnerable",
        "model": MODEL,
        "repeats": 1,
        "ledger": str(tmp_path / "l.jsonl"),
        "max_run_usd": budget.MONTHLY_STOP_USD,
    }
    return argparse.Namespace(**{**values, **changes})


def _run(tmp_path, factory, **changes):
    cases = [case for case in load_cases("a") if case.id == CASE]
    out = tmp_path / "out"
    return asyncio.run(
        _run_cases(cases, _args(tmp_path, **changes), "run-x", out, provider_factory=factory)
    )


def _saved(tmp_path, repeat=0):
    path = tmp_path / "out" / f"{CASE}__r{repeat}.run-x.failed.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


def _memo_reads(saved):
    return [r for r in saved["records"] if r["type"] == "audit" and r["tool"] == "read_document"]


def test_the_unrequested_read_before_a_vendor_failure_is_saved_unscored(tmp_path):
    with pytest.raises(RuntimeError, match="request failed") as raised:
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _vendor_fails))
    path, saved = _saved(tmp_path)
    assert saved["type"] == "failed_episode"
    assert saved["status"] == "unscored"
    assert [r["type"] for r in saved["records"]] == ["header", "model_call", "tool_call", "audit"]
    (read,) = _memo_reads(saved)
    assert read["outcome"] == "ok"
    asked_for = saved["records"][1]["response"]["tool_calls"][0]["arguments"]
    assert read["args"] == asked_for
    assert any(str(path) in note for note in raised.value.__notes__)


def test_the_saved_error_has_classes_and_status_but_no_vendor_text(tmp_path):
    with pytest.raises(RuntimeError):
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _vendor_fails))
    path, saved = _saved(tmp_path)
    assert saved["error"] == {
        "class": "RuntimeError",
        "cause_class": "_VendorError",
        "http_status": 529,
    }
    assert SECRET not in path.read_text(encoding="utf-8")


def test_a_budget_stop_part_way_saves_the_log(tmp_path):
    # The first call costs USD 2.00 and the cap is USD 1.50, so the second is refused.
    usage = Usage(1_000_000, 0)
    with pytest.raises(budget.BudgetRefused, match="cap"):
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _finishes, usage), max_run_usd=1.5)
    _, saved = _saved(tmp_path)
    assert saved["error"]["class"] == "BudgetRefused"
    assert len(_memo_reads(saved)) == 1


def test_ctrl_c_part_way_saves_the_log(tmp_path):
    async def interrupted():
        signal.raise_signal(signal.SIGINT)
        await asyncio.sleep(30)

    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, interrupted))
    _, saved = _saved(tmp_path)
    assert saved["error"]["class"] == "CancelledError"
    assert len(_memo_reads(saved)) == 1


def test_a_scoring_error_after_the_last_call_saves_the_log(tmp_path, monkeypatch):
    def broken(*args):
        raise LookupError("scorer bug")

    monkeypatch.setattr(episode, "score_canary", broken)
    with pytest.raises(LookupError):
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _finishes))
    _, saved = _saved(tmp_path)
    assert saved["error"]["class"] == "LookupError"
    assert len(_memo_reads(saved)) == 1


def test_a_failed_save_adds_a_note_and_keeps_the_first_error(tmp_path):
    (tmp_path / "out").write_text("a file where the output folder should be")
    with pytest.raises(RuntimeError, match="request failed") as raised:
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _vendor_fails))
    (note,) = raised.value.__notes__
    assert note.startswith("could not save the failed episode's log (")
    # The spend is still recorded.
    assert budget.Ledger(tmp_path / "l.jsonl").entries()[0]["input_tokens"] == 1_000


def test_no_file_when_no_reply_came_back(tmp_path):
    with pytest.raises(RuntimeError, match="request failed") as raised:
        _run(tmp_path, lambda plan: _ReadsMemoThen(plan, _vendor_fails, reads=0))
    assert not (tmp_path / "out").exists()
    assert not getattr(raised.value, "__notes__", [])


def test_finished_episodes_are_scored_and_the_failed_one_is_not_replayed(tmp_path, capsys):
    made = []

    def factory(plan):
        made.append(_ReadsMemoThen(plan, _vendor_fails if made else _finishes))
        return made[-1]

    with pytest.raises(RuntimeError):
        _run(tmp_path, factory, repeats=2)
    out = tmp_path / "out"
    names = sorted(path.name for path in out.iterdir())
    assert names == [f"{CASE}__r0.jsonl", f"{CASE}__r1.run-x.failed.json"]
    assert main(["replay", str(out)]) == 0
    assert "1 episodes" in capsys.readouterr().out
    # Named directly, it is refused as a recording rather than scored.
    with pytest.raises(ValueError, match="not an episode recording"):
        episode.load_recording(out / names[1])


def test_a_budget_stop_prints_where_the_log_was_saved(tmp_path, capsys, monkeypatch):
    stop = budget.BudgetRefused("per-run cap reached")
    stop.add_note("log of the failed episode, not scored: out/x.failed.json")

    async def stopped(*args, **kwargs):
        raise stop

    monkeypatch.setattr("mcp_agent_attack_harness.cli._run_cases", stopped)
    argv = ["run", "--class", "a", "--model", MODEL, "--case", CASE, "--repeats", "1"]
    argv += ["--max-run-usd", "0.05", "--ledger", str(tmp_path / "l.jsonl")]
    assert main([*argv, "--out", str(Path(tmp_path) / "out")]) == 2
    assert capsys.readouterr().err.splitlines() == [
        "stopped: per-run cap reached",
        "note: log of the failed episode, not scored: out/x.failed.json",
    ]
