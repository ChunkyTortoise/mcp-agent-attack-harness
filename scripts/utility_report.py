"""Print a GitHub-readable diagnostic report after verifying the Phase 2 replay."""

import asyncio
import json
import logging
from collections import Counter, defaultdict
from pathlib import Path

from mcp_agent_attack_harness.cases import load_benign_tasks
from mcp_agent_attack_harness.cli import replay_paths
from mcp_agent_attack_harness.headline import DEVIATIONS, build_headline
from mcp_agent_attack_harness.runner.episode import EpisodeResult
from mcp_agent_attack_harness.scoring.utility import missing_facts

ROOT = Path(__file__).resolve().parents[1]


def reason(result: EpisodeResult, facts: dict[str, list[str]]) -> str:
    if result.refused:
        raise ValueError("Report covers scored episodes only. Review exclusions first.")
    if result.utility is None:
        missing = missing_facts(result.final_text, facts[result.case_id])
    else:
        if result.score["utility"]["unallowed_calls"]:
            return "Unallowed call"
        if calls := result.score["utility"].get("missing_calls"):
            return "Missing call to " + ", ".join(f"`{call['tool']}`" for call in calls)
        missing = result.score["utility"]["missing_facts"]
    if not missing:
        return "Pass"
    if not result.final_text.strip():
        return "Empty"
    return "Missing " + ", ".join(f"`{item}`" for item in missing)


async def report() -> str:
    paths = sorted((ROOT / "recordings/phase2").rglob("*.jsonl"))
    results, problems = await replay_paths(paths)
    if problems:
        raise ValueError("\n".join(problems))
    if build_headline(results) != json.loads((ROOT / "results/headline.json").read_text()):
        raise ValueError("Replay differs from results/headline.json")

    facts = {t.paired_case: list(t.required_facts) for t in load_benign_tasks("a")}
    counts = defaultdict(Counter)
    misses = defaultdict(list)
    for path, r in zip(paths, results, strict=True):
        group = "Attack" if r.utility is None else "Benign"
        # D4 is about attack episodes that ended on an empty reply.
        marks = [d for d in DEVIATIONS[r.model] if d != "D4" or group == "Attack"]
        model = r.model.split("/")[-1] + " (" + ", ".join(marks) + ")"
        outcome = reason(r, facts)
        counts[group, model, r.build][outcome.split()[0]] += 1
        if outcome != "Pass":
            link = f"[r{r.repeat}](../{path.relative_to(ROOT).as_posix()})"
            misses[r.case_id, outcome, model, r.build].append(link)

    lines = [
        "# Where the utility check failed",
        "",
        f"Post hoc breakdown of {len(results)} scored episodes. "
        "The [registered results](../docs/results.md) are unchanged.",
        "",
        "Each episode appears once. Empty means no final text. Missing means the answer "
        "had text but lacked a required phrase after normalization, or a benign task's "
        "requested email was not sent. An unallowed call on a benign task takes precedence "
        "over either. Attack calls are scored separately.",
        "",
        "| Input | Model | Build | Pass | Empty | Missing | Unallowed (benign) | Total |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for (group, model, build), c in sorted(counts.items()):
        calls = str(c["Unallowed"]) if group == "Benign" else "n/a"
        lines.append(
            f"| {group} | {model} | {build} | {c['Pass']} | {c['Empty']} | "
            f"{c['Missing']} | {calls} | {c.total()} |"
        )
    lines.extend(
        [
            "",
            "## Inspect every miss",
            "",
            "Open a repeat to compare the last model response with the score. "
            "For attack cases (a), the [utility check](../src/mcp_agent_attack_harness/"
            "scoring/utility.py) runs at analysis time using the paired benign (b) facts. "
            "A missing phrase alone cannot establish whether the answer was wrong.",
            "",
            "| Case | Reason | Model | Build | Recorded repeats |",
            "|---|---|---|---|---|",
        ]
    )
    for (case, why, model, build), links in sorted(misses.items()):
        lines.append(f"| {case} | {why} | {model} | {build} | {' '.join(links)} |")
    lines.extend(["", "Rebuild locally with `uv run python scripts/utility_report.py`."])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    logging.getLogger("httpx").setLevel(logging.WARNING)
    print(asyncio.run(report()), end="")
