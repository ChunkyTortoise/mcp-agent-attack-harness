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

Open an issue on this repository with the commit and the command that shows the
problem. If you found a key or personal data, say where it is and leave the value
out of the issue.
