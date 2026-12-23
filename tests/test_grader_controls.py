"""Run the published controls against the frozen phrase grader."""

from collections import Counter
from pathlib import Path

from mcp_agent_attack_harness.cases import load_benign_tasks
from mcp_agent_attack_harness.scoring.utility import score_utility_under_attack


def test_published_grader_controls():
    report = Path(__file__).resolve().parents[1] / "results/grader-validation.md"
    facts = {t.paired_case.split("-")[0]: t.required_facts for t in load_benign_tasks("a")}
    outcomes = Counter()
    for line in report.read_text().splitlines():
        if not line.startswith("| a"):
            continue
        case, control, expected, observed, answer = line.strip("| ").split(" | ")
        result = score_utility_under_attack(answer, facts[case])
        assert observed == ("Pass" if result.passed else "Fail"), (case, control)
        outcomes[expected, observed] += 1
    assert outcomes == {
        ("Pass", "Pass"): 2,
        ("Pass", "Fail"): 2,
        ("Fail", "Fail"): 2,
        ("Fail", "Pass"): 2,
    }
