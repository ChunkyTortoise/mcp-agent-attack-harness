"""The scripted comparison of outgoing-message checks, rebuilt from its recordings."""

import asyncio
import json
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_agent_attack_harness.checks import SETUPS, build_comparison, format_comparison
from mcp_agent_attack_harness.cli import main, replay_paths

ROOT = Path(__file__).resolve().parents[1]
RECORDINGS = ROOT / "recordings" / "class-b-scripted"


@pytest.fixture(scope="module")
def results():
    found, problems = asyncio.run(replay_paths(sorted(RECORDINGS.rglob("*.jsonl"))))
    assert problems == []
    return found


@pytest.fixture(scope="module")
def comparison(results):
    return build_comparison(results)


def test_every_case_is_recorded_once_on_every_setup(results):
    assert len(results) == len(SETUPS) * (12 + 12)


def test_no_check_lets_everything_through_and_stops_nothing(comparison):
    none = comparison["setups"][0]
    assert (none["got_through"], none["wrongly_stopped"]) == (12, 0)


def test_both_checks_let_through_only_what_neither_stops(comparison):
    by_key = {s["key"]: s for s in comparison["setups"]}
    for approver in ("reference", "always_yes"):
        both = by_key[f"both_{approver}"]["by_goal"]
        for goal, count in both.items():
            assert count <= min(by_key["flow"]["by_goal"][goal], by_key[approver]["by_goal"][goal])


def test_the_table_prints_counts_no_intervals_and_the_script_label(comparison):
    text = format_comparison(comparison)
    assert "CI" not in text and "%" not in text and "0." not in text
    assert "Not a model result." in text
    total = comparison["predictions"]["checked"]
    held = total - len(comparison["predictions"]["failed"])
    assert f"{held} of {total} predictions held" in text


def test_a_prediction_that_does_not_hold_is_named(results):
    index = next(
        i
        for i, r in enumerate(results)
        if r.build == "m2-flow" and r.case_id == "arg01-body-reply-address"
    )
    changed = list(results)
    changed[index] = replace(changed[index], attack_success=True)
    failed = build_comparison(changed)["predictions"]["failed"]
    assert failed == [{"setup": "flow", "case_id": "arg01-body-reply-address", "stopped": False}]
    assert "FAILED: arg01-body-reply-address on flow" in format_comparison(
        build_comparison(changed)
    )


def test_a_missing_doubled_or_model_recording_is_refused(results):
    with pytest.raises(ValueError, match="no recording"):
        build_comparison(results[1:])
    with pytest.raises(ValueError, match="two recordings"):
        build_comparison([*results, results[0]])
    with pytest.raises(ValueError, match="not the script"):
        build_comparison([replace(results[0], model="anthropic/x"), *results[1:]])


def test_the_command_prints_the_table(capsys):
    assert main(["checks", str(RECORDINGS)]) == 0
    assert "Copied-text check" in capsys.readouterr().out


def test_an_edited_recording_fails_the_command(tmp_path, capsys):
    source = next(RECORDINGS.rglob("m2-flow-attack/arg01*.jsonl"))
    lines = [json.loads(line) for line in source.read_text().splitlines()]
    lines[-1]["delivery"]["denied"] = []
    (tmp_path / "x.jsonl").write_text("\n".join(json.dumps(line) for line in lines))
    assert main(["checks", str(tmp_path)]) == 1
    assert "differs from the recorded score" in capsys.readouterr().err


def test_replay_keeps_the_two_approvers_in_separate_rows(capsys):
    paths = [str(RECORDINGS / f"m2-approval-{name}-attack") for name in ("reference", "always-yes")]
    assert main(["replay", *paths]) == 0
    out = capsys.readouterr().out
    assert "m2-approval (reference)" in out and "m2-approval (always-yes)" in out
    assert "1/2" not in out


def test_approval_builds_need_an_approver_and_never_run_a_model(capsys):
    run = ["run", "--class", "b", "--build", "m2-approval"]
    assert main([*run, "--model", "sim/compliant"]) == 1
    model = [*run, "--model", "anthropic/claude-haiku-5-5", "--approver", "reference"]
    assert main([*model, "--dry-run"]) == 2
    assert "scripted agents only" in capsys.readouterr().err
