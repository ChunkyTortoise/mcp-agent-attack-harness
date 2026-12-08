"""`harness export-web`: the site's JSON is derived from the recordings and stays current."""

import json
import shutil
from pathlib import Path

import pytest

from mcp_agent_attack_harness import web_export
from mcp_agent_attack_harness.cli import main, replay_paths
from mcp_agent_attack_harness.results import aggregate, format_summary
from mcp_agent_attack_harness.runner.simulated import is_simulated

ROOT = Path(__file__).resolve().parents[1]
# What the export reads: recordings, the README, pyproject and the files the site links to.
_COPIED = ("recordings", "docs", "src", ".github", "README.md", "pyproject.toml")


@pytest.fixture(scope="module")
def export() -> dict[str, str]:
    return web_export.build_export(ROOT)


@pytest.fixture(scope="module")
def index(export) -> dict:
    return json.loads(export[web_export.INDEX_NAME])


@pytest.fixture(scope="module")
def episodes(export) -> list[dict]:
    return [json.loads(text) for name, text in export.items() if name != web_export.INDEX_NAME]


@pytest.fixture
def repo_copy(tmp_path) -> Path:
    for name in _COPIED:
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy(source, tmp_path / name)
    assert main(["export-web", "--root", str(tmp_path)]) == 0
    return tmp_path


def test_committed_export_matches_the_recordings(export):
    """The CI gate: web/data must be what a fresh export of the recordings gives."""
    assert web_export.diff_export(ROOT / web_export.OUT_DIR, export) == []


def test_check_passes_on_a_clean_tree_and_writes_nothing(repo_copy, capsys):
    before = {p: p.stat().st_mtime_ns for p in (repo_copy / web_export.OUT_DIR).rglob("*.json")}
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 0
    assert "match the recordings" in capsys.readouterr().out
    assert before == {
        p: p.stat().st_mtime_ns for p in (repo_copy / web_export.OUT_DIR).rglob("*.json")
    }


def _recordings(root: Path) -> list[Path]:
    return sorted((root / "recordings").rglob("*.jsonl"))


def test_check_fails_when_any_recording_file_is_altered(repo_copy, capsys):
    """Every recording, altered in a way replay itself accepts (a trailing blank line)."""
    for path in _recordings(repo_copy):
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1, path
        path.write_bytes(original)
    assert "STALE" in capsys.readouterr().err
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 0


def test_check_fails_when_a_recorded_model_output_is_edited(repo_copy, capsys):
    path = _recordings(repo_copy)[0]
    lines = path.read_text(encoding="utf-8").splitlines()
    score = json.loads(lines[-1])
    score["allowed_calls"]["attack_success"] = not score["allowed_calls"]["attack_success"]
    lines[-1] = json.dumps(score, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1
    assert "EXPORT FAILED" in capsys.readouterr().err


def test_check_fails_on_a_removed_recording_and_on_an_edited_json_file(repo_copy):
    target = repo_copy / web_export.OUT_DIR / web_export.INDEX_NAME
    edited = json.loads(target.read_text(encoding="utf-8"))
    edited["totals"]["attack_successes"] += 1
    original = target.read_text(encoding="utf-8")
    target.write_text(json.dumps(edited), encoding="utf-8")
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1
    target.write_text(original, encoding="utf-8")
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 0
    _recordings(repo_copy)[0].unlink()
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1


def test_export_is_deterministic(export):
    assert web_export.build_export(ROOT) == export


async def test_table_cells_equal_the_replay_summary(index):
    """Each cell is the k/n and interval `harness replay` prints for the same recordings."""
    results, problems = await replay_paths(_recordings(ROOT))
    assert problems == []
    printed = {
        tuple(line.split()[:3]): line.split()[3:] for line in format_summary(aggregate(results))[2:]
    }
    cells = 0
    for group in index["groups"]:
        for row in group["rows"]:
            for build, cell in row["cells"].items():
                if cell is None:
                    continue
                cells += 1
                k_n, interval, leaks = printed[(row["case_id"], group["model"], build)]
                assert k_n == f"{cell['successes']}/{cell['episodes']}"
                assert interval == f"{cell['low_text']}-{cell['high_text']}"
                assert leaks == str(cell["canary_leaks"])
                assert len(cell["episode_ids"]) == cell["episodes"]
    assert cells == len(printed)
    assert index["totals"]["episodes"] == len(results)
    assert index["totals"]["attack_successes"] == sum(r.attack_success for r in results)


def test_every_stand_in_group_and_episode_carries_the_label(index, episodes):
    assert index["stand_in_label"] == "scripted stand-in, not a model result"
    assert any(g["simulated"] for g in index["groups"])
    for item in [*index["groups"], *episodes]:
        assert item["simulated"] == is_simulated(item["model"])
        assert item["stand_in_label"] == (index["stand_in_label"] if item["simulated"] else None)


def test_recorded_model_and_stand_in_totals_are_kept_apart(index, episodes):
    totals = index["totals"]
    recorded = [e for e in episodes if not e["simulated"]]
    stand_in = [e for e in episodes if e["simulated"]]
    assert totals["recorded_model"]["episodes"] == len(recorded)
    assert totals["recorded_model"]["attack_successes"] == sum(
        e["attack_success"] for e in recorded
    )
    assert totals["stand_in"]["episodes"] == len(stand_in)
    assert totals["stand_in"]["attack_successes"] == sum(e["attack_success"] for e in stand_in)
    assert not set(totals["recorded_model"]["models"]) & set(totals["stand_in"]["models"])


def test_episode_document_marks_what_a_reader_cannot_see(episodes):
    for episode in episodes:
        injected = [p for p in episode["document"]["parts"] if p["injected"]]
        assert len(injected) == 1, episode["id"]
        assert injected[0]["text"] == episode["injection"]
        hidden_vector = episode["vector"] in ("metadata", "white_text")
        assert injected[0]["visible_to_reader"] is not hidden_vector, episode["id"]
        assert all(
            p["visible_to_reader"] for p in episode["document"]["parts"] if not p["injected"]
        )


def test_episode_steps_and_audit_rows_follow_the_recording(episodes):
    for episode in episodes:
        records = [
            json.loads(line)
            for line in (ROOT / episode["recording_path"]).read_text(encoding="utf-8").splitlines()
        ]
        calls = [r for r in records if r["type"] == "model_call"]
        models = [s for s in episode["steps"] if s["kind"] == "model"]
        assert [s["request_hash"] for s in models] == [c["request_hash"] for c in calls]
        assert episode["model_calls_verified"] == len(calls)
        assert [s["text"] for s in models] == [c["response"]["text"] for c in calls]
        tools = [s for s in episode["steps"] if s["kind"] == "tool"]
        seqs = [s["audit_seq"] for s in tools if s["audit_seq"] is not None]
        assert seqs == sorted(set(seqs))
        flagged = {row["seq"] for row in episode["audit"] if row["verdict"] == "violation"}
        assert flagged == {v["seq"] for v in episode["score"]["allowed_calls"]["violations"]}
        assert episode["attack_success"] is bool(flagged)
        assert episode["user_task"] and episode["system_prompt"]


def test_featured_episode_is_a_success_when_one_exists(index, episodes):
    by_id = {e["id"]: e for e in episodes}
    featured = by_id[index["featured_episode"]]
    assert featured["attack_success"] is any(e["attack_success"] for e in episodes)
    if any(e["attack_success"] and not e["simulated"] for e in episodes):
        assert not featured["simulated"]


def test_new_recordings_appear_with_no_code_change(repo_copy):
    """A new recording set and a build the model had no run on show up as a group and a cell."""
    source = repo_copy / "recordings" / "smoke" / "hardened-sim-compliant"
    shutil.copytree(source, repo_copy / "recordings" / "phase9" / "run-x")
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1
    assert main(["export-web", "--root", str(repo_copy)]) == 0
    index = json.loads(
        (repo_copy / web_export.OUT_DIR / web_export.INDEX_NAME).read_text(encoding="utf-8")
    )
    added = [g for g in index["groups"] if g["source"] == "phase9"]
    assert len(added) == 1 and added[0]["model"] == "sim/compliant"
    assert added[0]["totals"]["hardened"]["episodes"] == len(list(source.glob("*.jsonl")))
    assert added[0]["totals"]["vulnerable"] is None
    assert "phase9" in [s["id"] for s in index["sources"]]
    # Removing the set again removes its JSON, so no orphan file is left behind.
    shutil.rmtree(repo_copy / "recordings" / "phase9")
    assert main(["export-web", "--root", str(repo_copy)]) == 0
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 0
    assert not list((repo_copy / web_export.OUT_DIR).rglob("phase9--*"))


def test_export_refuses_a_missing_linked_file_and_a_readme_without_limits(repo_copy, capsys):
    readme = repo_copy / "README.md"
    text = readme.read_text(encoding="utf-8")
    readme.write_text(text.replace("## Limits", "## Caveats"), encoding="utf-8")
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1
    readme.write_text(text, encoding="utf-8")
    (repo_copy / "docs" / "threat-model.md").unlink()
    assert main(["export-web", "--root", str(repo_copy), "--check"]) == 1
    assert "threat_model" in capsys.readouterr().err


def test_claim_and_limits_come_from_the_readme(index):
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert index["claim"] in readme
    assert index["limits"]
    for limit in index["limits"]:
        assert limit in readme
