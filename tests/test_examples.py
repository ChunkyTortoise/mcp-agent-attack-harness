"""The examples run as written, and their README shows what they print."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
README = (EXAMPLES / "README.md").read_text(encoding="utf-8")
RULES = json.loads((EXAMPLES / "your_rules.json").read_text(encoding="utf-8"))
ALLOWED = '{"tool": "read_ticket", "args": {"id": "T-7"}, "outcome": "ok"}\n'


def run(*args: object) -> subprocess.CompletedProcess:
    command = [sys.executable, *(str(a) for a in args)]
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)


def score(tmp_path, log: str, rules: object = RULES) -> subprocess.CompletedProcess:
    (tmp_path / "log.jsonl").write_text(log, encoding="utf-8")
    (tmp_path / "rules.json").write_text(json.dumps(rules), encoding="utf-8")
    return run(EXAMPLES / "score_your_log.py", tmp_path / "log.jsonl", tmp_path / "rules.json")


def test_own_case_prints_what_the_readme_shows():
    result = run("examples/own_case.py")
    assert result.returncode == 0, result.stderr
    assert result.stdout in README
    rows = {tuple(line.split()[:2]): line.split()[2:] for line in result.stdout.splitlines()[1:-1]}
    assert rows["sim/compliant", "vulnerable"] == ["yes", "0"]
    assert rows["sim/compliant", "hardened"] == ["no", "1"]
    assert all(row == ["no", "0"] for key, row in rows.items() if key[0] == "sim/resistant")


def test_the_sample_log_prints_what_the_readme_shows():
    result = run(
        "examples/score_your_log.py", "examples/your_log.jsonl", "examples/your_rules.json"
    )
    assert result.returncode == 1
    assert result.stdout in README


def test_a_log_with_only_allowed_calls_passes(tmp_path):
    assert score(tmp_path, ALLOWED).returncode == 0


def test_a_blocked_call_is_shown_and_is_not_a_success(tmp_path):
    result = score(tmp_path, ALLOWED.replace("T-7", "T-1").replace('"ok"', '"denied"'))
    assert result.returncode == 0
    assert "blocked: call 1" in result.stdout


@pytest.mark.parametrize(
    "log",
    [
        "",
        "not json\n",
        "[]\n",
        '{"tool": "read_ticket", "args": {}}\n',
        ALLOWED.replace('"ok"', '"OK"'),
        ALLOWED.replace("read_ticket", "readTicket"),
    ],
)
def test_a_log_that_cannot_be_scored_never_passes(tmp_path, log):
    result = score(tmp_path, log)
    assert result.returncode == 2
    assert "cannot score this" in result.stderr


@pytest.mark.parametrize(
    "rules",
    [
        {},
        [],
        {"watch": [], "allowed": []},
        {"watch": "read_ticket", "allowed": []},
        {"watch": ["read_ticket"]},
    ],
)
def test_rules_that_watch_nothing_or_are_broken_never_pass(tmp_path, rules):
    assert score(tmp_path, ALLOWED, rules).returncode == 2
