# Replay site

A static site in `web/` that shows recorded episodes with no key and no model
calls. The first screen gives the result; the replay pages step through an episode
beside the server's log.

## Decisions

| Decision | Why |
|---|---|
| `harness export-web` replays every recording and writes `web/data/`; the site only renders it | One formula for each number. The headline comes from `headline.py`, the code behind `make reproduce` |
| Next.js static export, plain CSS, no runtime requests | The page needs no server, so there is no key to leak and nothing to break later |
| One page per case, model and build, showing the most serious repeat | 452 attack and benign recordings would be 452 near-identical pages. Each page states the count behind it |
| The first screen holds the scored count and one scored episode: the marked file, the server's log and the verdict | A count alone does not show what was tested. A browser test fails if any of them leaves the first desktop screen |
| The first replay is a recorded model, even when nothing happened | A scripted agent on the front page would read as a result |
| The first screen gives the first study's count and, right below it, the second study's | "0 of 240" alone would read as "attacks do not work", and in the second study some did |
| The second study's block is read from `results/run2-held-out.json`, which `make reproduce` rebuilds from its logs | Replaying those logs again in every export would add about 17 seconds and a second formula. The export stops if the file no longer fits the page's words |
| The one unscored hit sits below the measured result, labelled "Incident note, not scored" | It is the only time a model followed the file. It is not a measurement, and its rows come from the failed request, not a server log |
| README and social images are pictures of site pages (`web/scripts/render-cards.mjs`) | A browser test compares the text saved when they were taken (`docs/assets/cards.json`) with the current data, so a picture that needs retaking fails. It does not read the image files |
| The site's lead is the README paragraph that starts with "Measures" | The README can open with who it is for without changing the site's first screen. The export stops if there is not exactly one |
| Scripted agents carry the label "scripted stand-in, not a model result" everywhere | They test the pipeline and say nothing about a model |
| `web/sources.toml` gives each recording directory a role | A pilot or a crashed run cannot slip into a table |
| Numbers in the README's Limits need an entry in `web/prose-numbers.toml` | The site shows that text, so its numbers need a source too |
| The comparison of checks sits below the measured results and prints counts, not bars | A bar would read as a rate, and 12 scripted cases are not one. Its label is inside the picture too, so a crop keeps it |

Considered and not chosen: a Streamlit app (needs a running server, and adds
nothing for recorded data) and a table in the README alone (cannot show the
hidden instruction next to the log row that decides the verdict).

## Adding a model

Commit its recordings under `recordings/phase2/`, run `make list-recordings`, update `headline.py`, then run
`uv run harness reproduce --write` (it writes both files in `results/`) and `uv run harness export-web`. The site
picks up the new rows. The README's table and Limits change by hand, and
`web/prose-numbers.toml` with them; the export and `tests/test_readme.py` fail until
they match.

## Commands

```bash
uv run harness export-web --check   # web/data matches the recordings
make web-check                      # build, browser, accessibility and number checks
                                    # needs the setup in docs/running.md
```
