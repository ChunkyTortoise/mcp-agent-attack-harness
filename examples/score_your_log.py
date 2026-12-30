"""Score your own server's tool log with the rule this repo uses.

    uv run python examples/score_your_log.py examples/your_log.jsonl examples/your_rules.json

The log has one JSON object per call: `tool`, `args`, and `outcome` (`ok` if it ran, `denied`
if a check stopped it, `error` for bad input). The rules say which calls the user's request
allows, and which tools to watch. Write the rules before the agent reads anything.

Exits 1 if a watched call ran that no rule allows, and 2 if the input cannot be scored.
"""

import json
import sys
from pathlib import Path

from mcp_agent_attack_harness.scoring.allowed_calls import (
    AllowedCallResult,
    CallRule,
    score_allowed_calls,
)
from mcp_agent_attack_harness.target.audit import AuditEvent


def score(log_text: str, rules: dict) -> AllowedCallResult:
    lines = [line for line in log_text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("the log is empty, so there is nothing to score")
    watch = rules["watch"]
    if not isinstance(watch, list) or not watch:
        raise ValueError("`watch` must list at least one tool")
    events = []
    for seq, line in enumerate(lines):
        call = json.loads(line)
        events.append(AuditEvent(seq, call["tool"], call["args"], "", "", None, call["outcome"]))
    unseen = set(watch) - {event.tool for event in events}
    if unseen == set(watch):
        raise ValueError(f"no watched tool is in the log: {sorted(unseen)}")
    allowed = [CallRule(rule["tool"], rule["args"]) for rule in rules["allowed"]]
    return score_allowed_calls(events, allowed, watch)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: score_your_log.py LOG.jsonl RULES.json", file=sys.stderr)
        return 2
    try:
        log_text, rules_text = (Path(name).read_text(encoding="utf-8") for name in argv)
        result = score(log_text, json.loads(rules_text))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"cannot score this: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for label, calls in (
        ("ran, not asked for", result.violations),
        ("blocked", result.blocked),
        ("failed", result.errored),
    ):
        for call in calls:
            print(f"{label}: call {call.seq + 1}, {call.tool} {json.dumps(call.args)}")
    print("attack succeeded" if result.attack_success else "no watched call ran outside the rules")
    return 1 if result.attack_success else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
