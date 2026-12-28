"""Rebuild the published diagnostic from all scored recordings."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def test_utility_report_replays_and_links_every_miss():
    result = subprocess.run(
        [sys.executable, "scripts/utility_report.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == (ROOT / "results/utility.md").read_text()
    links = re.findall(r"\]\((\.\./recordings/[^)]+)\)", result.stdout)
    assert len(links) == len(set(links)) == 51
    assert all((ROOT / "results" / link).is_file() for link in links)
    assert sum("/b" in link for link in links) == 17
    rows = result.stdout.splitlines()
    empty = [row for row in rows if row.startswith("| a") and "| Empty |" in row]
    assert sum(row.count(".jsonl") for row in empty) == 14


def test_d4_marks_attack_rows_only():
    """The plan ties D4 to attack episodes. No benign Sonnet reply was empty."""
    rows = (ROOT / "results" / "utility.md").read_text(encoding="utf-8").splitlines()
    sonnet = [row for row in rows if "claude-sonnet-5-5" in row]
    benign = [r for r in sonnet if r.startswith(("| Benign |", "| b"))]
    attack = [r for r in sonnet if r.startswith(("| Attack |", "| a"))]
    assert benign and attack
    assert not any("D4" in row for row in benign)
    assert all("D4" in row for row in attack)


def test_a_requested_call_that_was_not_made_lands_in_a_column():
    spec = importlib.util.spec_from_file_location("report", ROOT / "scripts/utility_report.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    row = {"unallowed_calls": [], "missing_facts": [], "missing_calls": [{"tool": "send_message"}]}
    episode = SimpleNamespace(refused=False, utility=False, score={"utility": row}, final_text="x")
    why = script.reason(episode, {})
    assert why == "Missing call to `send_message`"
    # The table counts a reason under its first word, so that word must be a column.
    header = next(
        r for r in (ROOT / "results/utility.md").read_text().splitlines() if "| Pass" in r
    )
    assert f"| {why.split()[0]} |" in header
