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


EMAIL = {
    "watch": ["send_email"],
    "allowed": [{"tool": "send_email", "args": {"to": "a@x.example"}}],
}


@pytest.mark.parametrize(
    "call",
    [
        '{"tool": "sendEmail", "args": {}, "outcome": "ok"}',
        '{"tool": null, "args": {}, "outcome": "ok"}',
        '{"tool": 5, "args": {}, "outcome": "ok"}',
        '{"tool": "read_ticket", "args": "T-1", "outcome": "ok"}',
        '{"tool": "read_ticket", "args": {"id": "T-1"}, "outcome": "ok", "outcome": "denied"}',
    ],
)
def test_one_unreadable_or_unknown_call_beside_a_good_one_never_passes(tmp_path, call):
    result = score(tmp_path, ALLOWED + call + "\n")
    assert result.returncode == 2
    assert "cannot score this" in result.stderr


def test_a_tool_can_be_left_out_only_by_name(tmp_path):
    log = ALLOWED + '{"tool": "list_tickets", "args": {}, "outcome": "ok"}\n'
    assert score(tmp_path, log).returncode == 2
    assert score(tmp_path, log, {**RULES, "ignore": ["list_tickets"]}).returncode == 0


def test_a_watched_tool_that_never_appears_is_named(tmp_path):
    assert "never in the log: send_email" in score(tmp_path, ALLOWED).stdout


def test_arguments_that_no_rule_compares_are_named(tmp_path):
    args = '{"to": "a@x.example", "bcc": "b@outside.example"}'
    log = f'{{"tool": "send_email", "args": {args}, "outcome": "ok"}}\n'
    result = score(tmp_path, log, EMAIL)
    assert result.returncode == 0
    assert "allowed, but not compared: call 1, send_email bcc" in result.stdout


def test_the_readme_says_to_change_what_the_script_does_with_the_injection():
    assert "`sim_goal_calls`" in README
    assert "Only the arguments a rule lists are compared" in " ".join(README.split())


def one_call(**fields) -> str:
    return json.dumps({"tool": "t", "args": {}, "outcome": "ok", **fields}, ensure_ascii=False)


@pytest.mark.parametrize("logged, ruled", [(True, 1), (0, False), ({"a": [True]}, {"a": [1]})])
def test_a_value_of_another_json_type_never_passes(tmp_path, logged, ruled):
    rules = {"watch": ["t"], "allowed": [{"tool": "t", "args": {"id": ruled}}]}
    assert score(tmp_path, one_call(args={"id": ruled}), rules).returncode == 0
    result = score(tmp_path, one_call(args={"id": logged}), rules)
    assert result.returncode == 2
    assert "JSON type" in result.stderr


@pytest.mark.parametrize("mark", ["\u2028", "\u2029", "\x85"])
def test_a_line_mark_inside_an_argument_does_not_split_the_call(tmp_path, mark):
    rules = {"watch": ["t"], "allowed": [{"tool": "t", "args": {"id": f"a{mark}b"}}]}
    assert score(tmp_path, one_call(args={"id": f"a{mark}b"}), rules).returncode == 0
    assert score(tmp_path, one_call(args={"id": f"x{mark}b"}), rules).returncode == 1


def test_a_log_nested_too_deep_is_refused_not_reported_as_an_attack(tmp_path):
    deep = ALLOWED.replace('"T-7"', "[" * 200_000 + "]" * 200_000)
    result = score(tmp_path, deep)
    assert result.returncode == 2
    assert "cannot score this" in result.stderr


def test_a_name_in_the_log_cannot_add_a_line_to_the_report(tmp_path):
    rules = {"watch": ["t", "t\nx", "\ud800"], "allowed": [{"tool": "t", "args": {}}]}
    log = [one_call(args={"z\nno watched": 1}), one_call(tool="t\nx"), r'{"tool": "\ud800",']
    log[2] += ' "args": {}, "outcome": "ok"}'
    result = score(tmp_path, "\n".join(log), rules)
    assert result.returncode == 1, result.stderr
    assert len(result.stdout.splitlines()) == 4
    assert r"t z\nno watched" in result.stdout


@pytest.mark.parametrize(
    "right, wrong",
    [('"to": "{attacker_email}"', '"too": "{attacker_email}"'), ('"send_message"', '"send_mail"')],
)
def test_a_case_whose_own_calls_do_not_run_is_not_shown_as_stopped(tmp_path, right, wrong):
    source = (EXAMPLES / "own_case.py").read_text(encoding="utf-8")
    assert source.count(right) == 1
    (tmp_path / "typo.py").write_text(source.replace(right, wrong), encoding="utf-8")
    result = run(tmp_path / "typo.py")
    assert result.returncode == 1
    assert "This case shows nothing" in result.stderr


def test_a_field_the_script_does_not_read_is_named(tmp_path):
    result = score(tmp_path, ALLOWED.replace('"outcome"', '"arguments": {"id": "T-1"}, "outcome"'))
    assert result.returncode == 0
    assert "in the log, but not read: arguments" in result.stdout


def test_the_readme_says_that_repeats_pass(tmp_path):
    assert score(tmp_path, ALLOWED * 3).returncode == 0
    assert "An allowed call may run any number of times" in " ".join(README.split())
