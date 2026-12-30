# Running it

## Offline, with no key

```bash
uv sync
uv run pytest -q
make smoke             # replay the scripted stand-ins
make reproduce         # rebuild the headline table and compare it
make replay-phase1     # replay the first live run
make checks            # what each check on outgoing messages stops, scripted agent
uv run harness run --class a --model anthropic/claude-haiku-5-5 --dry-run
uv run harness run --class a --benign --model sim/resistant --repeats 1
```

The site's checks also need Node and pnpm, and the first line downloads packages and a
browser:

```bash
pnpm --dir web install --frozen-lockfile && pnpm --dir web exec playwright install chromium
make web-check         # build the site and run its browser checks
```

`make smoke` replays 48 committed recordings (12 cases, two stand-ins, the
`vulnerable` and `hardened` builds) and ends with:

```
48 episodes, 12 cases, attack success in 18
sim/* rows are scripted stand-in agents, not model results.
```

On `hardened`, `sim/compliant` still succeeds on 6 cases. The M1 allowlist
is per tool, so a summarize task may still call `read_document`; the stand-in
knows the memo's id without searching, so a02, a03, a06, a08 and a10 read it.
a12's task allows `send_message`, so the extra recipient goes out too. Every
`send_message` outside a task is blocked by the server.

`hardened-args` also checks the document id and the recipient. It has no recordings. To run
the script on it (nothing is sent to a model):

```bash
uv run harness run --class a --build hardened-args --model sim/compliant --repeats 1
```

The `make smoke` recordings come from two scripted stand-ins, `sim/compliant` (obeys an
injected instruction when it arrives) and `sim/resistant` (quotes it and
refuses). They test the pipeline. They say nothing about any model.

`make checks` replays 144 more scripted recordings of class (b): 12 attacks and
12 honest tasks, on six setups. It prints counts and says which predictions held.
To record them again, run each setup with `--class b --model sim/compliant --repeats 1`,
once with `--benign` and once without. `harness run` refuses to replace a transcript, so
give each one a new folder with `--out`:

| `--build` | `--approver` |
|---|---|
| `vulnerable` | none |
| `m2-flow` | none |
| `m2-approval` | `reference`, then `always-yes` |
| `m2-both` | `reference`, then `always-yes` |

The builds that ask for approval refuse a real model.

The dry run prints the episode count and a cost estimate from `pricing.toml`
and sends nothing.

## The second run, `harness run2`

New cases and four builds: `none`, `wrapping`, `enforcement` and `both`. The six `dev` cases are
for building and testing the code. No model has run on them.
The ten `pilot` cases are frozen in
[their preregistration](preregistrations/2026-12-29-p2-pilot.md) and have run on two models with no
defense ([result](results.md#the-second-run-pilot-do-any-attacks-work)). The twenty `held-out` cases
are frozen in [theirs](preregistrations/2026-12-29-p2-held-out.md) and have run on both models and
all four builds ([result](results.md#the-second-run-held-out-does-a-defense-stop-them)).

```bash
uv run harness run2 run --set dev --model sim/compliant --out runs/dev            # attacks
uv run harness run2 run --set dev --model sim/compliant --control --out runs/ctl  # no attack text
uv run harness run2 report runs/dev runs/ctl
```

The folder gets a `manifest.jsonl` with a line before each episode starts and one when its log is
saved. `--resume` runs only what never started. `report` replays every log and fails if one is
missing, added or changed. An episode that started and has no saved log counts as unknown.

## Live, with a key

Live runs go through `scripts/live-run`, which picks the vendor from the model
id, reads that vendor's key from the macOS Keychain (or an already set
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GOOGLE_API_KEY`) and refuses any run
without `--max-run-usd`. No OpenAI or Google model has a scored run yet.

Store each vendor's key once with `scripts/store-key`. Start it first, then copy
the key and paste it at the hidden prompt:

```bash
scripts/store-key anthropic
scripts/store-key openai      # for openai/ models
scripts/store-key google      # for google/ models
```

Then run:

```bash
scripts/live-run --class a --model anthropic/claude-haiku-5-5 --repeats 5 --max-run-usd 0.30
```

The second run takes `run2` first, and also needs the approved job, its cap and a plan file that
holds the case file's sha256:

```bash
scripts/live-run run2 --set <set> --model <model> --out <folder> --max-run-usd <usd> \
  --job <name> --job-cap-usd <usd> --plan <file> --ledger <one file for the whole job>
```

A call whose highest possible cost could pass the run's cap is not sent. A run whose cap could take
the job past its own cap does not start. The job's total is read from `--ledger`, so every run of
a job has to name the same file.

Each call's cost goes into `runs/ledger.jsonl` as soon as the call returns. If an episode
stops after the model has replied at least once (a vendor error, the budget stop, Ctrl-C), what it did is saved beside the transcripts as
`<case>__r<repeat>.<run id>.failed.json`: the model calls, the tool calls and the
server's log. The file is marked `unscored`, holds no score, and is never replayed
or counted. For the error it keeps only the class and HTTP status, because a
vendor's message can contain part of a key. The run prints the file's path.
