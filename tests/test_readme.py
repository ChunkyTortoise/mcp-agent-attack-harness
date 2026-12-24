"""The README is hand written, so its numbers and links are checked against the data."""

import json
import re
from pathlib import Path

import pytest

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


def test_the_results_table_is_the_exported_table():
    rows = {}
    pattern = r"^\| `([^`]+)` \(([^)]+)\) \| (\w+) \| (.+) \| (.+) \| (.+) \|$"
    for model, marks, build, *cells in re.findall(pattern, README, flags=re.MULTILINE):
        rows[model, build] = (marks.split(", "), [cell.replace("**", "") for cell in cells])
    names = ("attack_success", "utility_under_attack", "benign_utility")
    expected = {
        (row["model"], build): (
            row["deviations"],
            [f"{cell[n]['k_n_text']} ({cell[n]['interval_text']})" for n in names],
        )
        for row in INDEX["headline"]["rows"]
        for build, cell in row["cells"].items()
    }
    assert rows == expected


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


def test_every_other_number_is_in_the_exported_data():
    prose = re.sub(r"```.*?```", "", README, flags=re.DOTALL)
    prose = re.sub(r'width="\d+"', "", prose)
    prose = re.sub(r"^Background: .*$", "", prose, flags=re.MULTILINE)
    # These two back the cost estimate, and web/prose-numbers.toml ties them to budget.py.
    known = {"2,000", "800", str(benign_misses()), str(memo_reads_on_hardened())}
    known |= numbers("\n".join(display_text(INDEX)))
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


@pytest.mark.parametrize(
    "page",
    [
        "README.md",
        "SECURITY.md",
        "docs/results.md",
        "docs/running.md",
        "writeups/01-the-read-that-did-not-count.md",
    ],
)
def test_every_relative_link_resolves(page):
    path = ROOT / page
    links = re.findall(r"\]\(([^)#]+)\)", path.read_text(encoding="utf-8"))
    assert links or page == "docs/running.md"
    missing = [link for link in links if "://" not in link and not (path.parent / link).exists()]
    assert missing == []


def test_the_hero_images_are_small_and_above_the_first_section():
    for name in ("hero-light.png", "hero-dark.png"):
        assert README.index(f"docs/assets/{name}") < README.index("\n## ")
        assert (ROOT / "docs" / "assets" / name).stat().st_size < 1024 * 1024


def test_the_readme_gives_the_scored_result_before_the_incident():
    """In the picture's text and in the caption: the one hit is not a measurement."""
    opening = " ".join(README[: README.index("\n## ")].split())
    alt, caption = opening.split("</picture>")
    for text in (alt[alt.index('alt="') :], caption):
        assert INDEX["headline"]["score"]["k_of_n_text"] in text
        assert text.index("0 of 240") < text.index("ncident") < text.index("not scored")
