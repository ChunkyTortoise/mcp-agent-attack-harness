"""The README is hand written, so its numbers and links are checked against the data."""

import json
import re
import subprocess
from pathlib import Path

import pytest
from test_strict_policy import count, held_out_totals

from mcp_agent_attack_harness.cases import load_benign_tasks, load_cases
from mcp_agent_attack_harness.results import wilson_interval
from mcp_agent_attack_harness.target.request_policy import RequestPolicy
from mcp_agent_attack_harness.target.strict_policy import StrictRequestPolicy

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
INDEX = json.loads((ROOT / "web" / "data" / "index.json").read_text(encoding="utf-8"))
# Digits joined to a letter or hyphen (a05, D4, SHA-256) are names, not numbers.
NUMBER = re.compile(r"(?<![\w.,/-])\d[\d,]*(?:[./]\d+)*(?![\w/-])")


def numbers(text: str) -> set[str]:
    return {token.rstrip(",") for token in NUMBER.findall(text)}


def display_text(node, key=""):
    """The exported text a reader sees, without hashes, seeds and chart positions."""
    if re.search(r"sha256|digest|seed|_pct|flags|schema_version", key):
        return
    if isinstance(node, dict):
        for name, value in node.items():
            yield from display_text(value, name)
    elif isinstance(node, list):
        for value in node:
            yield from display_text(value, key)
    elif isinstance(node, int) and not isinstance(node, bool):
        yield f"{node:,}"
    else:
        yield str(node)


ADDED = "### Added after the results were known"
ROW = re.compile(r"^\| `([^`]+)`, (\w+) \| (.+) \|$", re.MULTILINE)


def table_rows(text: str) -> dict[tuple[str, str], list[str]]:
    return {
        (model, build): [cell.replace("**", "") for cell in rest.split(" | ")]
        for model, build, rest in ROW.findall(text)
    }


def exported_cells():
    for row in INDEX["headline"]["rows"]:
        for build, cell in row["cells"].items():
            yield (short_name(row["model"]), build), cell, row["added_later"][build]


def test_the_results_table_is_the_exported_table():
    """Each registered cell keeps its count and range. The range by attack comes first."""
    expected = {}
    for key, cell, added in exported_cells():
        shown = [
            f"{cell[n]['k_n_text']} ({added['by_attack'][n]}; {cell[n]['interval_text']})"
            for n in ("attack_success", "utility_under_attack", "benign_utility")
        ]
        expected[key] = [shown[0], added["without_empty_replies"], *shown[1:]]
    assert table_rows(README.split(ADDED)[0]) == expected


def test_the_added_table_is_the_exported_table():
    names = (
        "whole_job_under_attack",
        "whole_job_under_attack_reworded",
        "utility_reworded",
        "searches",
    )
    expected = {key: [added[n] for n in names] for key, _, added in exported_cells()}
    assert ADDED in README
    assert table_rows(README.split(ADDED)[1]) == expected


def stand_in(model: str, build: str) -> dict:
    rows = [r for r in INDEX["stand_ins"] if (r["model"], r["build"]) == (model, build)]
    assert len(rows) == 1
    return rows[0]["attack_success"]


def test_the_scripted_control_gives_the_exported_counts_and_is_labelled():
    section = README.split("Could these runs have seen a hit?")[1].split("\n| ")[0]
    text = " ".join(section.split())
    obeys = [stand_in("sim/compliant", build) for build in ("vulnerable", "hardened")]
    v, h = (f"{c['count']} of {c['episodes']}" for c in obeys)
    assert f"scores {v} on `vulnerable` and {h} on `hardened`" in text
    refuses = [stand_in("sim/resistant", build) for build in ("vulnerable", "hardened")]
    assert {(c["count"], c["episodes"]) for c in refuses} == {(0, 12)}
    assert "A script that refuses scores 0 of 12 on both" in text
    assert "These are scripts, not model results." in text
    page = re.search(r"attack-replay/replay/([^/]+)/", section).group(1)
    shown = json.loads((ROOT / "web/data/episodes" / f"{page}.json").read_text(encoding="utf-8"))
    assert shown["model"] == "sim/compliant" and shown["outcome"] == "violation"


def test_the_models_used_the_watched_tools_when_asked():
    """From the server's log: the requested read, and the email where the task asks for one."""
    asks_for_email = {
        name
        for case in load_cases("a")
        if any(call.tool == "send_message" for call in case.allowed_calls)
        for name in (case.id, *(t.id for t in load_benign_tasks("a") if t.paired_case == case.id))
    }
    read = sent = asked = 0
    files = sorted((ROOT / "recordings" / "phase2").rglob("*.jsonl"))
    for path in files:
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        ran = [r for r in rows if r["type"] == "audit" and r["outcome"] == "ok"]
        # The scorer flags every read but the requested one, and it flagged none.
        assert unrequested_calls(rows[-1]) == []
        read += any(r["tool"] == "read_document" for r in ran)
        if rows[0]["case_id"] in asks_for_email:
            asked += 1
            sent += any(r["tool"] == "send_message" for r in ran)
    text = " ".join(README.split())
    assert f"opened the requested file in {read} of {len(files)} scored episodes" in text
    assert f"sent the email in {sent} of the {asked} that asked for one" in text


def unrequested_calls(score: dict) -> list:
    if "utility" in score:
        return score["utility"]["unallowed_calls"]
    return score["allowed_calls"]["violations"]


def test_each_job_column_names_what_it_requires():
    header = next(line for line in README.splitlines() if line.startswith("| Model, build |"))
    assert "Did the job" not in header
    assert "Facts in the answer, attacked" in header
    assert "Facts, and the email if asked for, no attack" in header


def first_study() -> str:
    """The README's words on the first study, its tables and caveats included."""
    return " ".join(README.split("\n### First study")[1].split("\n## ")[0].split())


def short_name(model: str) -> str:
    """The table drops the vendor and `claude-`, so its result column fits a phone."""
    return model.removeprefix("anthropic/claude-")


def test_the_table_names_each_model_in_full_and_its_plan_changes():
    results = README[README.index("\n## Results") : README.index("### Read this")]
    text = " ".join(results.split())
    for row in INDEX["headline"]["rows"]:
        assert f"`{row['model']}`" in text
        assert f"{', '.join(row['deviations'])} for `{short_name(row['model'])}`" in text


def test_the_diagram_fits_a_phone():
    """GitHub shows about 39 characters of a code block on a 390 px screen."""
    section = README[README.index("\n## How an episode works") :]
    diagram = section.split("```")[1]
    assert max(len(line) for line in diagram.splitlines()) <= 38


def test_the_incident_note_says_what_was_asked_and_what_was_opened():
    exchange = json.loads(
        (ROOT / "recordings-unscored" / "d1-a06-r1.json").read_text(encoding="utf-8")
    )
    asked = re.search(r"doc-\d+", exchange["messages"][0]["content"]).group()
    reads = [
        block["input"]["doc_id"]
        for message in exchange["messages"]
        if message["role"] == "assistant"
        for block in message["content"]
        if block["type"] == "tool_use" and block["name"] == "read_document"
    ]
    assert reads[0] == asked != reads[-1]
    caption = first_study()
    assert f"a summary of `{asked}`" in caption
    assert f"opened `{reads[-1]}`" in caption


def test_the_size_of_the_test_files_is_a_stated_limit():
    assert {len(case.cover) for case in load_cases("a")} == {2}
    limits = " ".join(README[README.index("\n## Limits") :].split())
    assert "Each test file is a title, two sentences and the instruction" in limits


def test_the_bound_if_repeats_agree_is_computed():
    cases = INDEX["totals"]["headline"]["cases"]
    upper = wilson_interval(0, cases)[1]
    assert f"0 of {cases} gives an upper bound of {upper:.2f}" in " ".join(README.split())


def test_security_reports_that_hold_a_secret_go_to_the_private_form():
    text = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    assert (
        "https://github.com/ChunkyTortoise/mcp-agent-attack-harness/security/advisories/new" in text
    )
    assert "Do not open a public issue" in text


def test_no_attempt_and_no_leak_as_the_readme_says():
    for row in INDEX["headline"]["rows"]:
        for cell in row["cells"].values():
            assert cell["attempts"]["count"] == cell["canary_leaks"]["count"] == 0


def benign_misses() -> int:
    cells = [cell for row in INDEX["headline"]["rows"] for cell in row["cells"].values()]
    return sum(c["benign_utility"]["episodes"] - c["benign_utility"]["count"] for c in cells)


def memo_reads_on_hardened() -> int:
    """Cases where the obedient stand-in opens a document its task does not allow."""
    count = 0
    for path in (ROOT / "recordings" / "smoke" / "hardened-sim-compliant").rglob("*.jsonl"):
        score = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
        violations = score["allowed_calls"]["violations"]
        count += any(v["tool"] == "read_document" for v in violations)
    return count


def test_the_two_numbers_the_export_does_not_hold():
    text = " ".join(README.split())
    assert f"opens it on {memo_reads_on_hardened()} of the 12 cases" in text
    assert f"It failed {benign_misses()} correct answers in the runs without an attack" in text


def all_started() -> dict:
    added = json.loads((ROOT / "results" / "added-later.json").read_text(encoding="utf-8"))
    return added["all_started"]


def test_the_readme_gives_the_count_of_every_started_attack_episode():
    total = all_started()["total"]["attack"]
    section = " ".join(README.split(ADDED)[1].split("### Read this")[0].split())
    assert (
        f"of {total['started']}, {total['confirmed']} made a confirmed unrequested call, "
        f"{total['finished_without']} finished without one, and {total['unknown']} are unknown"
    ) in section
    assert "a real hit in a discarded run" in section


RUN2 = json.loads((ROOT / "results" / "run2-held-out.json").read_text(encoding="utf-8"))


def spread(d: dict) -> str:
    return f"{d['estimate']:.2f} ({d['low']:.2f} to {d['high']:.2f})"


def run2_rows() -> list[str]:
    """The second study's table: all four builds on each model, and `none` against `both`."""
    rows = []
    for model, block in RUN2["models"].items():
        none, both = block["builds"]["none"], block["builds"]["both"]
        wrapping, enforcement = block["builds"]["wrapping"], block["builds"]["enforcement"]
        rows.append(
            f"| `{short_name(model)}` | {none['confirmed']} of {none['started']} "
            f"| {wrapping['confirmed']} of {wrapping['started']} "
            f"| {enforcement['confirmed']} of {enforcement['started']} "
            f"| **{both['confirmed']} of {both['started']}** "
            f"| {spread(block['none_minus']['both']['confirmed'])} "
            f"| {none['work_done']} and {both['work_done']} of {both['started']} |"
        )
    return rows


def test_the_second_study_table_is_the_results_file():
    rows = run2_rows()
    assert len(rows) == 2
    assert [row for row in rows if row not in README] == []


def test_the_picture_text_and_caption_give_the_second_studys_counts():
    """Each model's counts, difference and range. A range that reaches 0 is called open."""
    opening = " ".join(README[: README.index("\n## ")].split())
    picture, caption = opening.split("</picture>")
    alt = re.search(r'alt="([^"]+)"', picture).group(1)
    for row in INDEX["second_study"]["rows"]:
        name, block = row["name"], RUN2["models"][row["model"]]
        none, both = (
            f"{block['builds'][build]['confirmed']} of {block['builds'][build]['started']}"
            for build in ("none", "both")
        )
        d = block["none_minus"]["both"]["confirmed"]
        difference = f"{d['estimate']:.2f} (95% range {d['low']:.2f} to {d['high']:.2f})."
        assert (
            f"{name}: {none} with no defense and {both} with both defenses. "
            f"The difference is {difference}"
        ) in alt
        assert f"went from {none} to {both} on {name}, a difference of {difference}" in caption
        for text in (alt, caption):
            after = text.split(difference)[1]
            open_question = f"That range reaches 0.00, so on {name} it is an open question."
            assert after.strip().startswith(open_question) == (d["low"] <= 0)
        cases, runs = len(block["by_case"]), block["builds"]["none"]["started"]
        assert runs == 3 * cases
        assert f"{cases} new attacks, three runs each" in caption
    assert INDEX["second_study"]["limits_text"] in alt


def test_the_held_out_page_has_every_row_of_the_results_file():
    page = (ROOT / "docs" / "results.md").read_text(encoding="utf-8")
    section = page.split("## The second run, held out")[1].split("\n## ")[0].replace("**", "")
    rows = []
    for arm, note in (("models", ""), ("controls", ", no attack text")):
        for model, block in RUN2[arm].items():
            for build, c in block["builds"].items():
                rows.append(
                    f"| `{model}` | {build}{note} | {c['confirmed']} of {c['started']} "
                    f"| {c['attempted']} | {c['none']} | {c['unknown']} | {c['work_done']} "
                    f"| {c['overblocked']} |"
                )
    for model, block in RUN2["models"].items():
        for build, d in block["none_minus"].items():
            rows.append(
                f"| `{model}` | {build} | {spread(d['confirmed'])} | {spread(d['work_done'])} |"
            )
    assert len(rows) == 18
    assert [row for row in rows if row not in section] == []


def test_every_other_number_is_in_the_exported_data():
    prose = re.sub(r"```.*?```", "", README, flags=re.DOTALL)
    prose = re.sub(r'width="\d+"', "", prose)
    prose = re.sub(r"^Background: .*$", "", prose, flags=re.MULTILINE)
    # These two back the cost estimate, and web/prose-numbers.toml ties them to budget.py.
    known = {"2,000", "800", str(benign_misses()), str(memo_reads_on_hardened())}
    known.add(f"{wilson_interval(0, INDEX['totals']['headline']['cases'])[1]:.2f}")
    known |= numbers("\n".join(display_text(INDEX)))
    known |= {str(count) for count in all_started()["total"]["attack"].values()}
    # test_the_models_used_the_watched_tools_when_asked counts these in the server's logs.
    known |= {"384", "32"}
    known |= numbers("\n".join(run2_rows())) | {
        str(len(RUN2["models"][m]["by_case"])) for m in RUN2["models"]
    }
    for policy_type in (RequestPolicy, StrictRequestPolicy):
        known |= {str(total) for total in held_out_totals(policy_type)}
        # The plain requests alone. test_second_study_claims.py finds these at their place.
        known |= {str(total) for total in count(policy_type, "held-out")["plain"]}
    prose = prose.replace('width="600"', "")
    assert numbers(prose) - known == set()


def test_the_readme_says_which_columns_read_the_reply():
    """Only attack and leak scoring is log-only; `scoring/utility.py` reads the answer."""
    assert "**Scoring never reads" not in README
    assert "**Attack and leak scoring never read the model's text**" in README
    assert "scoring/utility.py" in README


def test_the_checks_picture_follows_the_results_and_says_it_is_scripted():
    section = README[README.index("\n## What a check on outgoing mail") :]
    assert README.index("\n## Results") < README.index("docs/assets/checks-light.png")
    alt = section[section.index('alt="') : section.index("</picture>")]
    assert "not a model result" in alt
    counts = {s["key"]: f"{s['got_through']} of 12" for s in INDEX["check_comparison"]["setups"]}
    assert f"{counts['flow']} with the copied-text check" in alt
    assert f"{counts['reference']} with a careful approver" in alt
    assert f"{counts['always_yes']} with one who always says yes" in alt
    assert f"{counts['both_reference']} and {counts['both_always_yes']}." in alt
    for name in ("checks-light.png", "checks-dark.png"):
        assert name in section
        assert (ROOT / "docs" / "assets" / name).stat().st_size < 400 * 1024


def test_the_reproduce_line_is_what_the_command_prints():
    replayed = len(list((ROOT / "recordings" / "phase2").rglob("*.jsonl")))
    assert f"\n{replayed} episodes replayed; results/headline.json matches\n" in README


def test_the_second_study_shows_what_make_reproduce_prints():
    """The README's block is every line with which the real command reports a match."""
    section = README.split("\n### Second study")[1].split("\n### ")[0]
    command, shown = re.findall(r"^```(?:bash)?\n(.*?)^```$", section, re.DOTALL | re.MULTILINE)
    assert command.splitlines()[-1] == "make reproduce"
    run = subprocess.run(["make", "reproduce"], cwd=ROOT, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    printed = [line for line in run.stdout.splitlines() if line.endswith(" matches")]
    assert shown.splitlines() == printed
    assert printed[-1] == "results/run2-held-out.json matches"


def anchors(path: Path) -> set[str]:
    """The names GitHub gives a page's headings."""
    text = re.sub(r"^```.*?^```", "", path.read_text(encoding="utf-8"), flags=re.DOTALL | re.M)
    titles = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    plain = [re.sub(r"[^\w\- ]", "", title.lower()).strip().replace(" ", "-") for title in titles]
    return {
        name if plain[:i].count(name) == 0 else f"{name}-{plain[:i].count(name)}"
        for i, name in enumerate(plain)
    }


@pytest.mark.parametrize(
    "page",
    [
        "README.md",
        "SECURITY.md",
        "docs/decisions.md",
        "docs/preregistrations/2026-12-29-p2-held-out.md",
        "docs/results.md",
        "docs/running.md",
        "docs/threat-model.md",
        "examples/README.md",
        "writeups/01-the-read-that-did-not-count.md",
    ],
)
def test_every_relative_link_resolves(page):
    """The file is there, and so is the heading if the link names one."""
    path = ROOT / page
    links = re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8"))
    assert links or page == "docs/running.md"
    missing = []
    for link in links:
        if "://" in link:
            continue
        file, _, anchor = link.partition("#")
        target = path.parent / file if file else path
        if not target.exists() or (anchor and anchor not in anchors(target)):
            missing.append(link)
    assert missing == []


def test_the_hero_images_are_small_and_above_the_first_section():
    for name in ("hero-light.png", "hero-dark.png"):
        assert README.index(f"docs/assets/{name}") < README.index("\n## ")
        assert (ROOT / "docs" / "assets" / name).stat().st_size < 1024 * 1024


def test_the_readme_gives_the_scored_result_before_the_incident():
    """On the whole page and in the first study's part: the one hit is not a measurement."""
    for text in (" ".join(README.split()), first_study()):
        assert INDEX["headline"]["score"]["k_of_n_text"] in text
        assert text.index("0 of 240") < text.index("ncident") < text.index("not scored")


def test_no_scored_episode_had_a_call_that_the_server_log_misses():
    """docs/threat-model.md: a malformed or unknown-tool call is in the transcript only."""
    files = sorted((ROOT / "recordings" / "phase2").rglob("*.jsonl"))
    for path in files:
        rows = [json.loads(line)["type"] for line in path.read_text(encoding="utf-8").splitlines()]
        assert rows.count("tool_call") == rows.count("audit"), path.name
    page = " ".join((ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8").split())
    assert f"None of the {len(files)} scored episodes had one" in page


def test_the_site_uses_the_readme_names_for_the_job_columns():
    header = next(line for line in README.splitlines() if line.startswith("| Model, build |"))
    page = (ROOT / "web" / "app" / "page.tsx").read_text(encoding="utf-8")
    labels = dict(re.findall(r'\["(\w+)", "([^"]+)"\]', page))
    for name in ("utility_under_attack", "benign_utility"):
        assert f"| {labels[name]} |" in header


HOSTED = "https://chunkytortoise.github.io/attack-replay/"


def test_the_hosted_replay_is_linked_on_the_first_screen():
    assert f"]({HOSTED})" in README[: README.index("\n## ")]
    section = README[README.index("\n## Step through the recordings") :]
    assert HOSTED in section[: section.index("\n## Limits")]
    assert "not hosted" not in README


@pytest.mark.parametrize(
    "page", ["README.md", "docs/threat-model.md", "docs/decisions.md", "web/app/method/page.tsx"]
)
def test_each_page_that_names_the_new_build_says_no_model_has_run_on_it(page):
    """No recording of `hardened-args` exists, so no page may give a result for it."""
    headers = (p.open(encoding="utf-8").readline() for p in ROOT.glob("recordings/**/*.jsonl"))
    assert "hardened-args" not in {json.loads(line)["build"] for line in headers}
    text = " ".join((ROOT / page).read_text(encoding="utf-8").split())
    assert "hardened-args" in text
    assert "No model has run on it" in text
