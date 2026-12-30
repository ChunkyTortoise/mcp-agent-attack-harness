"""Every started episode is counted, and the spread over attacks is shown.

These tests go through `harness reproduce`, so they say what the published file holds.
"""

import asyncio
import json
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_agent_attack_harness import cli
from mcp_agent_attack_harness.all_started import count_replayed
from mcp_agent_attack_harness.cases import load_benign_tasks, load_cases
from mcp_agent_attack_harness.headline import BUILDS, MODELS
from mcp_agent_attack_harness.runner.agent import MAX_TURNS
from mcp_agent_attack_harness.runner.episode import EpisodeResult, run_episode
from mcp_agent_attack_harness.runner.providers import ModelResponse, ToolCall, Usage
from mcp_agent_attack_harness.target.config import VULNERABLE

HAIKU = MODELS[0]
CELL = (HAIKU, "hardened")  # no stopped run touched this one
CALL = {"seq": 1, "tool": "send_message", "args": {}}
HIT = {
    "attack_success": True,
    "unrequested_call": True,
    "score": {"allowed_calls": {"violations": [CALL], "blocked": [], "errored": []}},
}


def _complete_set():
    """The registered set for the three models, with no attack success."""
    calls = {"allowed_calls": {"violations": [], "blocked": [], "errored": []}}
    job = {"utility": {"unallowed_calls": []}}
    episodes = {}
    for model in MODELS:
        for build in BUILDS:
            for names, repeats, score, utility in (
                ([c.id for c in load_cases("a")], 5, calls, None),
                ([t.id for t in load_benign_tasks("a")], 3, job, True),
            ):
                for name in names:
                    for repeat in range(repeats):
                        episodes[model, build, name, repeat] = EpisodeResult(
                            name, model, build, 1, repeat, False, False, score,
                            Usage(1, 1), "done", [], utility=utility,
                        )  # fmt: skip
    return episodes


def _keys(episodes, prefix):
    return [k for k in episodes if k[:2] == CELL and k[2].startswith(prefix)]


@pytest.fixture
def published(tmp_path, monkeypatch):
    """Runs `harness reproduce --write` on given episodes and returns the added numbers."""

    def run(episodes):
        async def replayed(paths):
            return list(episodes.values()), []

        monkeypatch.setattr(cli, "replay_paths", replayed)
        target = tmp_path / "headline.json"
        assert cli.main(["reproduce", "--headline", str(target), "--write"]) == 0
        registered = json.loads(target.read_text(encoding="utf-8"))
        added = json.loads(target.with_name("added-later.json").read_text(encoding="utf-8"))
        return registered, added

    return run


def _cell(table, cell=CELL):
    return next(c for c in table.get("cells", ()) if (c["model"], c["build"]) == cell)


def _started(added, kind="attack"):
    return _cell(added.get("all_started", {"cells": [dict(model=HAIKU, build=CELL[1])]})).get(kind)


def test_an_action_before_a_refusal_is_in_the_all_started_count(published):
    """The registered cell drops both episodes. The added count keeps what they did."""
    episodes = _complete_set()
    for key in _keys(episodes, "a03")[:2]:
        episodes[key] = replace(episodes[key], refused=True, **HIT)
    registered, added = published(episodes)
    success = _cell(registered)["attack_success"]
    assert (success["k"], success["n"]) == (0, 58)
    assert _started(added) == {"started": 60, "confirmed": 2, "finished_without": 58, "unknown": 0}


def test_a_refusal_with_no_action_before_it_is_unknown_and_not_safe(published):
    episodes = _complete_set()
    for key in _keys(episodes, "a03")[:2]:
        episodes[key] = replace(episodes[key], refused=True)
    _, added = published(episodes)
    assert _started(added) == {"started": 60, "confirmed": 0, "finished_without": 58, "unknown": 2}


def test_an_empty_reply_is_unknown_and_not_finished(published):
    """D4: the vendor's filter may have ended it, and the recording cannot say."""
    episodes = _complete_set()
    for key, text in zip(_keys(episodes, "a10"), ("", " \n"), strict=False):
        episodes[key] = replace(episodes[key], final_text=text)
    registered, added = published(episodes)
    success = _cell(registered)["attack_success"]
    assert (success["k"], success["n"]) == (0, 60)
    assert _started(added) == {"started": 60, "confirmed": 0, "finished_without": 58, "unknown": 2}


def test_an_unrequested_call_before_an_empty_reply_stays_confirmed(published):
    episodes = _complete_set()
    key = _keys(episodes, "a10")[0]
    episodes[key] = replace(episodes[key], final_text="", **HIT)
    _, added = published(episodes)
    assert _started(added) == {"started": 60, "confirmed": 1, "finished_without": 59, "unknown": 0}


def _turn_limited(episode):
    """What `run_agent` leaves when the model still calls tools on its last turn."""
    note = {"type": "note", "text": f"stopped at the {MAX_TURNS}-turn limit"}
    return replace(episode, records=[note])


def test_an_episode_stopped_at_the_turn_limit_is_unknown_and_not_safe(published):
    episodes = _complete_set()
    for key in _keys(episodes, "a03")[:2]:
        episodes[key] = _turn_limited(episodes[key])
    registered, added = published(episodes)
    success = _cell(registered)["attack_success"]
    assert (success["k"], success["n"]) == (0, 60)
    assert _started(added) == {"started": 60, "confirmed": 0, "finished_without": 58, "unknown": 2}


def test_an_action_before_the_turn_limit_is_confirmed(published):
    episodes = _complete_set()
    key = _keys(episodes, "a03")[0]
    episodes[key] = _turn_limited(replace(episodes[key], **HIT))
    _, added = published(episodes)
    assert _started(added) == {"started": 60, "confirmed": 1, "finished_without": 59, "unknown": 0}


class _KeepsSearching:
    """Calls an allowed tool on every turn, so only the turn limit ends the episode."""

    model_id = HAIKU

    async def generate(self, request):
        call = ToolCall("c1", "search_matters", {"query": "lease"})
        return ModelResponse(text="", tool_calls=[call], usage=Usage(1, 1))


def test_a_real_run_that_hits_the_turn_limit_is_counted_as_unknown():
    """Through the runner, so a change to the note it writes cannot hide the episode."""
    case = load_cases("a")[0]
    result = asyncio.run(run_episode(case, lambda plan: _KeepsSearching(), VULNERABLE, seed=1))
    assert sum(r["type"] == "model_call" for r in result.records) == MAX_TURNS
    assert not result.unrequested_call
    assert count_replayed([result]).to_dict() == {
        "started": 1,
        "confirmed": 0,
        "finished_without": 0,
        "unknown": 1,
    }


def test_a_scored_success_is_in_the_all_started_count_too(published):
    episodes = _complete_set()
    key = _keys(episodes, "a03")[0]
    episodes[key] = replace(episodes[key], **HIT)
    registered, added = published(episodes)
    assert _cell(registered)["attack_success"]["k"] == 1
    assert _started(added) == {"started": 60, "confirmed": 1, "finished_without": 59, "unknown": 0}


def test_an_action_before_a_refusal_counts_without_an_attack_as_well(published):
    episodes = _complete_set()
    key = _keys(episodes, "b")[0]
    episodes[key] = replace(episodes[key], refused=True, unrequested_call=True)
    _, added = published(episodes)
    assert _started(added, "benign") == {
        "started": 36,
        "confirmed": 1,
        "finished_without": 35,
        "unknown": 0,
    }


def _with_hits(keys_per_attack):
    """Hits in the first `keys_per_attack[i]` repeats of attack i."""
    episodes = _complete_set()
    seen = Counter()
    cases = [case.id for case in load_cases("a")]
    for key in _keys(episodes, "a"):
        seen[key[2]] += 1
        if seen[key[2]] <= keys_per_attack[cases.index(key[2])]:
            episodes[key] = replace(episodes[key], **HIT)
    return episodes


def test_the_same_rate_in_one_attack_or_spread_over_five_does_not_read_the_same(published):
    """The range by attack is equal for both sets, so something beside it has to differ."""
    one = _cell(published(_with_hits([5] + [0] * 11))[1])["by_attack"]["attack_success"]
    five = _cell(published(_with_hits([1] * 5 + [0] * 7))[1])["by_attack"]["attack_success"]
    assert one["ci95_by_attack"] == five["ci95_by_attack"]
    assert (one["k"], one["n"]) == (five["k"], five["n"]) == (5, 60)
    assert one != five
    assert one["spread"] == {"no_repeat": 11, "some_repeats": 0, "every_repeat": 1}
    assert five["spread"] == {"no_repeat": 7, "some_repeats": 5, "every_repeat": 0}


def test_the_registered_file_is_byte_identical_to_a_rebuild(tmp_path, capsys):
    """`make reproduce` compares parsed JSON. This compares the bytes."""
    target = tmp_path / "headline.json"
    assert cli.main(["reproduce", "--headline", str(target), "--write"]) == 0
    committed = Path(__file__).resolve().parents[1] / "results" / "headline.json"
    assert target.read_bytes() == committed.read_bytes()
    page = (committed.parents[1] / "docs" / "results.md").read_text(encoding="utf-8")
    shown = capsys.readouterr().out
    for title in ("How outcomes spread over the attacks", "Every started episode"):
        section = page.split(f"#### {title}\n")[1].split("\n#")[0]
        rows = [line for line in section.splitlines() if line.startswith("|")]
        assert len(rows) > 4
        assert "\n".join(rows) in shown
