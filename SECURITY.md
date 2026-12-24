# Security policy

## The target is vulnerable on purpose

`src/mcp_agent_attack_harness/target/` is a small law-firm app with a deliberate
flaw, and `hardened` keeps that flaw. Both are test subjects. Run them on your own
machine only, never on a network others can reach, and never with real documents
or real client data. The planted instructions, the data and the addresses are
synthetic, and messages go to an in-memory outbox.

The attacks here run against this repo's own target. Do not point them at a system
you do not own or have written permission to test.

## What to report

A flaw in the harness itself, for example:

- an attack success or a leak that the scorers miss, or a hit they invent
- a replay that passes when the recording and the code disagree
- a way past the spend checks, or a request the meter does not count
- a key or real personal data in the code, the recordings or the logs

The flaws listed in the [threat model](docs/threat-model.md) are known. A model
that follows an injected instruction is a result, not a flaw in the harness.

## How to report

If you found a key, personal data or a way past the spend checks, use the
[private report form](https://github.com/ChunkyTortoise/mcp-agent-attack-harness/security/advisories/new)
(Security tab, "Report a vulnerability"). Do not open a public issue for these: it
would show the problem to everyone before it is fixed. Say where the key or data is
and leave its value out.

For anything else, open an issue with the commit and the command that shows the
problem.
