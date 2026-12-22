# Replay site

A static site in `web/` that shows recorded episodes with no key and no model
calls. Recruiters read the first screen; engineers can step through an episode
and check it against the recording.

## Decisions

| Decision | Why |
|---|---|
| `harness export-web` replays every recording and writes `web/data/`; the site only renders it | One formula for each number. The headline comes from `headline.py`, the code behind `make reproduce` |
| Next.js static export, plain CSS, no runtime requests | The page needs no server, so there is no key to leak and nothing to break later |
| One page per case, model and build, showing the most serious repeat | 452 recordings would be 452 near-identical pages. Each page states the count behind it |
| The first replay is a recorded model, even when nothing happened | A scripted agent on the front page would read as a result |
| Scripted agents carry the label "scripted stand-in, not a model result" everywhere | They test the pipeline and say nothing about a model |
| `web/sources.toml` gives each recording directory a role | A pilot or a crashed run cannot slip into a table |
| Numbers in the README's Limits need an entry in `web/prose-numbers.toml` | The site shows that text, so its numbers need a source too |

Considered and not chosen: a Streamlit app (needs a running server, and adds
nothing for recorded data) and a table in the README alone (cannot show the
hidden instruction next to the log row that decides the verdict).

## Adding a model

Commit its recordings under `recordings/phase2/`, update `headline.py`, then run
`uv run harness reproduce --write` and `uv run harness export-web`. The site
picks up the new rows with no change in `web/`.

## Commands

```bash
uv run harness export-web --check   # web/data matches the recordings
make web-check                      # build, browser, accessibility and number checks
```
