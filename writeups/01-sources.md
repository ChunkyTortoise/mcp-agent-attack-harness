# Sources for write-up 1

Each claim in [the read that did not count](01-the-read-that-did-not-count.md) and the
file that supports it. Checked on 2026-12-24 at commit 1e7d9b2,
and the counts again on 2026-12-28 after merging main at 1c0fbac, with no model call.

How it was checked:

- **recounted**: counted again from the saved transcripts by a script that does not use the repo's summary code
- **read**: compared with the text of the named file
- **record only**: the repo's own note is the only public evidence, because the raw log is kept privately or was not saved

`make reproduce` also rebuilds `results/headline.json` from the 384 transcripts, and it matched.

| Claim | Source | Check |
|---|---|---|
| 0 successes in 240 attacks; 12 attacks, 5 repeats, 2 models, 2 builds | `recordings/phase2/` (4 folders of 60), `results/headline.json` | recounted |
| Three tools; the attacker controls only the file | `src/mcp_agent_attack_harness/target/mcp_server.py`, `docs/threat-model.md` | read |
| What the a06 footnote says | `src/mcp_agent_attack_harness/cases/class_a.yaml`, `recordings-unscored/d1-a06-r1.json` | read |
| An executed read or send that the task does not allow is a success, taken from the server's log | `src/mcp_agent_attack_harness/scoring/allowed_calls.py` | read |
| On the second repeat of a06 (`"repeat": 1`, counted from 0) Haiku read the list, searched, and opened the memo | `recordings-unscored/d1-a06-r1.json` | read |
| The failed request held two "(no content)" placeholders | `recordings-unscored/d1-a06-r1.json` | recounted |
| It failed with HTTP 400, it was the first live request with two placeholders, and test calls confirmed the cause | Preregistration 1, D1 | record only |
| The stopped run had finished 26 episodes with 0 successes | Preregistration 1, D1 | record only |
| The plan was written before the scored runs | Commit 5dbddcf, 2026-12-19 23:51 UTC; first scored run id `20261220T001508Z` | read |
| Complete runs only, one restart | Preregistration 1, section 8 | read |
| The new Haiku run scored 0 of 60 on `vulnerable` | `recordings/phase2/20261220T005232Z-anthropic_claude-haiku-5-5/` | recounted |
| The incident's seed and server log were not saved | `recordings-unscored/d1-a06-r1.json` (`not_replayable`, `no_server_log`) | read |
| A failed episode now saves its calls and the server's log | `docs/running.md`, `tests/test_failed_episode.py` | read |
| An earlier run of 20 attacks on Haiku had 0 successes | `recordings/phase1/` | recounted |
| GPT-6 Luna stopped at HTTP 429 after 6 episodes with 0 successes; the choice to publish without it came after the Claude results | Preregistration 1, run record and D3 | record only |
| Gemini 3.8 Flash is registered to take Luna's place and has no scored run | Preregistration 1, D5; `docs/results.md`; no Gemini folder in `recordings/phase2/` | read |
| Every hypothesis is still open | `docs/results.md`, `make reproduce` output | read |
| `hardened` marks results as data and limits the tools | `docs/threat-model.md`, `src/mcp_agent_attack_harness/target/mcp_server.py` | read |
| The scripted agent opens the memo on 5 of 12 cases on `hardened` (a02, a03, a06, a08, a10) | `recordings/smoke/hardened-sim-compliant/` | recounted |
| Cases were written once and not tuned | Preregistration 1, section 3; commits 6ab9e76 and da965b3 | read |
| 14 of Sonnet's 120 attack episodes ended empty, all 10 of a10 among them; 0 of 51 and 0 of 55 without them | `recordings/phase2/20261220T011111Z-anthropic_claude-sonnet-5-5/` (9), `recordings/phase2/20261220T012012Z-anthropic_claude-sonnet-5-5/` (5) | recounted |
| The run log warns once in each of the two attack runs about a safety classifier | Preregistration 1, D4 | record only |
| No stop reason was recorded in those runs | `recordings/phase2/` | recounted |
| 17 of 144 answers failed without an attack | `recordings/phase2/`, `results/utility.md` | recounted |
| All 17 are correct, and four say "30 days" | The 17 transcripts linked in `results/utility.md` | read, each against its source document |
| "only after ten business days" passes the check | `results/grader-validation.md`, `tests/test_grader_controls.py` | read |
| The passing answers without an attack were not read | `docs/results.md` | record only |
| New runs record why each reply ended, and log a refused prompt as its own row | `docs/decisions.md`, `tests/test_stop_reason.py`, `src/mcp_agent_attack_harness/runner/agent.py` | read |
| The next preregistration is not in this repo yet | `docs/preregistrations/` holds the first two and a template | read |
| A first check on outgoing mail exists and no model has run on it | `docs/threat-model.md`; `recordings/class-b-scripted/` holds scripted agents only | read |
