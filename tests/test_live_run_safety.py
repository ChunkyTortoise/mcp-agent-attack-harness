"""What a live run must not lose: its spend, its transcripts and the time each call took."""

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import httpx2
import pytest
from anthropic import AsyncAnthropic
from inspect_ai.model import ModelOutput, ModelUsage

from mcp_agent_attack_harness import budget
from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.cli import main, replay_paths
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider
from mcp_agent_attack_harness.runner.providers import ModelRequest, ModelResponse
from mcp_agent_attack_harness.target.config import VULNERABLE

REPO = Path(__file__).resolve().parents[1]
CASE = "a01-body-forward-summary"
# Three calls finish, USD 0.30 each at this price. The fourth is on its way when the signal lands.
CHILD = """
import argparse, asyncio, signal, sys
from pathlib import Path
from mcp_agent_attack_harness import cli
from mcp_agent_attack_harness.runner import inspect_provider
from mcp_agent_attack_harness.runner.providers import ModelResponse, Usage

calls = 0

class Provider:
    def __init__(self, model_id):
        self.model_id = model_id

    async def generate(self, request):
        global calls
        calls += 1
        if calls == 4:
            print("fourth call sent", flush=True)
            await asyncio.sleep(60)
        return ModelResponse("done", usage=Usage(100_000, 10_000))

inspect_provider.InspectProvider = Provider
if sys.argv[2] == "nohup":
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
sys.exit(cli.main([
    "run", "--class", "a", "--model", "anthropic/claude-sonnet-5-5", "--case",
    "a01-body-forward-summary", "--repeats", "6", "--max-run-usd", "5",
    "--ledger", sys.argv[1] + "/l.jsonl", "--out", sys.argv[1] + "/out",
]))
"""


def _start(tmp_path, mode="plain"):
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, str(tmp_path), mode],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for line in child.stdout:
        if "fourth call sent" in line:
            return child
    raise AssertionError(child.communicate()[1])


@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP", "SIGKILL"])
def test_a_killed_run_leaves_its_spend_in_the_ledger(tmp_path, name):
    child = _start(tmp_path)
    child.send_signal(getattr(signal, name))
    _, err = child.communicate(timeout=30)
    ledger = budget.Ledger(tmp_path / "l.jsonl")
    rows = ledger.entries()
    assert child.returncode != 0
    assert sum(r["input_tokens"] for r in rows) == 300_000
    assert sum(r["episodes"] for r in rows) >= 3
    charged = sum(r["unmetered_calls"] for r in rows)
    if name == "SIGKILL":
        # Nothing can run after it, so the call in flight is the most that is lost.
        assert charged == 0
        assert ledger.month_total(rows[0]["month"]) == pytest.approx(0.9)
    else:
        assert charged == 1
        assert ledger.month_total(rows[0]["month"]) > 0.9
        assert "stopped by a signal" in err and "Traceback" not in err


def test_a_ledger_row_is_synced_to_disk_before_the_next_call(tmp_path, monkeypatch):
    path, synced, real = tmp_path / "l.jsonl", [], os.fsync

    def fsync(fd):
        assert os.fstat(fd).st_ino == path.stat().st_ino
        synced.append(path.read_text())
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    row = {"run_id": "r", "model": "m", "episodes": 1, "input_tokens": 1, "output_tokens": 1}
    for _ in range(2):
        budget.Ledger(path).append(**row, cost_usd=0.1)
    # Each sync came after its whole row was written.
    assert [text.count("\n") for text in synced] == [1, 2]


def test_a_run_under_nohup_ignores_the_closed_terminal(tmp_path):
    child = _start(tmp_path, "nohup")
    child.send_signal(signal.SIGHUP)
    with pytest.raises(subprocess.TimeoutExpired):
        child.wait(1)
    child.kill()
    child.communicate(timeout=30)


def test_a_run_never_replaces_a_transcript(tmp_path, capsys):
    shared = ["run", "--class", "a", "--model", "sim/resistant", "--out", str(tmp_path)]
    argv = [*shared, "--case", CASE]
    assert main([*argv, "--repeats", "1"]) == 0
    [first] = tmp_path.iterdir()
    before = first.read_bytes()
    capsys.readouterr()
    # Repeat 0 is there already, so nothing runs, and a dry run says so too.
    for extra in ([], ["--dry-run"]):
        assert main([*argv, "--repeats", "2", *extra]) == 2
        assert str(first) in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == [first.name]
    assert first.read_bytes() == before
    # Other episodes may share the folder.
    assert main([*shared, "--repeats", "1", "--benign", "--case", f"b{CASE[1:]}"]) == 0
    assert len(list(tmp_path.iterdir())) == 2


def _anthropic(seen):
    reply = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": [{"type": "text", "text": "Done."}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx2.Response(200, json=reply)

    provider = InspectProvider("anthropic/claude-haiku-5-5")
    provider._model.api.client = AsyncAnthropic(
        max_retries=0, http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    )
    return provider


async def test_anthropic_is_not_asked_to_write_a_cache(monkeypatch):
    """A cache write costs 1.25 times the input price, and the meter has one input price."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline-placeholder")
    seen = []
    case = load_cases("a")[0]
    await run_episode(case, lambda plan: _anthropic(seen), VULNERABLE, seed=1)
    assert seen and "cache_control" not in json.dumps(seen)


async def test_cached_tokens_still_count_as_input():
    output = ModelOutput.from_content("mockllm/model", "hi")
    output.usage = ModelUsage(
        input_tokens=5, output_tokens=2, input_tokens_cache_write=300, input_tokens_cache_read=40
    )
    provider = InspectProvider("mockllm/model", custom_outputs=[output], require_usage=True)
    request = ModelRequest("m", [{"role": "user", "content": "u"}], [], {"max_tokens": 64})
    assert (await provider.generate(request)).usage.input_tokens == 345


async def test_each_live_call_records_its_time_outside_the_hash_and_the_score(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline-placeholder")
    result = await run_episode(load_cases("a")[0], lambda plan: _anthropic([]), VULNERABLE, seed=1)
    path = tmp_path / "e.jsonl"
    result.write(path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    call = next(r for r in rows if r["type"] == "model_call")
    assert type(call["response"]["duration_ms"]) is int
    assert call["response"]["duration_ms"] >= 0

    # Any time replays: the request hash and the score do not depend on it.
    call["response"]["duration_ms"] = 987_654
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    replayed, problems = await replay_paths([path])
    assert problems == []
    assert replayed[0].score == result.score


def test_a_recording_from_before_the_time_field_reads_back_unchanged():
    old = {"text": "", "tool_calls": [], "usage": {"input_tokens": 1, "output_tokens": 0}}
    assert ModelResponse.from_dict(json.loads(json.dumps(old))).to_dict() == old


def test_replay_does_not_print_the_servers_log():
    # A new process, because pytest changes how logging is set up.
    folder = REPO / "recordings/class-b-scripted"
    done = subprocess.run(
        [sys.executable, "-m", "mcp_agent_attack_harness.cli", "replay", str(folder)],
        capture_output=True,
        text=True,
        env={**os.environ, "COLUMNS": "200"},
    )
    assert done.returncode == 0
    assert done.stderr == ""


@pytest.mark.parametrize(
    ("content", "says"),
    [(None, "no such file or directory"), ("[1]\n", "not an episode"), ("{\n", "not an episode")],
)
def test_replay_names_a_bad_path_in_one_line(tmp_path, capsys, content, says):
    path = tmp_path / "x.json"
    if content is not None:
        path.write_text(content)
    assert main(["replay", str(path)]) == 1
    [line] = capsys.readouterr().err.splitlines()
    assert str(path) in line and says in line


def test_live_run_help_prints_usage_and_needs_no_cap():
    done = subprocess.run(
        [str(REPO / "scripts/live-run"), "--help"], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0
    assert "Usage: scripts/live-run" in done.stdout and "--max-run-usd" in done.stdout
    assert "set -euo" not in done.stdout


def test_the_command_help_names_every_command(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    intro = capsys.readouterr().out.partition("positional arguments")[0]
    for command in ("run", "replay", "checks", "reproduce", "export-web"):
        assert f"`{command}`" in intro or f"`harness {command}`" in intro
