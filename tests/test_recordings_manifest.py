"""recordings.sha256 pins every committed recording.

A replay takes the model's replies from the recording, so it cannot notice an edited final
answer. The hash list can. It shows that a file changed since it was listed, not who made it.
"""

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "recordings.sha256"
FOLDERS = ("recordings", "recordings-unscored")
SCRIPT = ROOT / "scripts" / "recording_hashes.py"


def listed(root: Path) -> dict[str, str]:
    lines = (root / MANIFEST).read_text(encoding="utf-8").splitlines()
    pairs = [line.split("  ", 1) for line in lines]
    assert len({path for _, path in pairs}) == len(pairs), "a file is listed twice"
    return {path: digest for digest, path in pairs}


def on_disk(root: Path) -> dict[str, str]:
    files = [p for folder in FOLDERS for p in (root / folder).rglob("*.json*")]
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files
    }


def check(root: Path, *flags: str) -> subprocess.CompletedProcess:
    """What `make reproduce` runs before it replays anything. Both streams, in `stdout`."""
    command = [sys.executable, str(SCRIPT), "--root", str(root), *flags]
    result = subprocess.run(command, capture_output=True, text=True)
    result.stdout += result.stderr
    return result


@pytest.fixture
def copy(tmp_path):
    for folder in FOLDERS:
        shutil.copytree(ROOT / folder, tmp_path / folder)
    shutil.copy(ROOT / MANIFEST, tmp_path / MANIFEST)
    return tmp_path


def test_every_recording_is_listed_with_its_hash():
    hint = "a recording was added, removed or edited; if that is meant, run `make list-recordings`"
    assert listed(ROOT) == on_disk(ROOT), hint


def test_reproduce_checks_the_hashes_first():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "\nreproduce: verify-recordings\n" in makefile
    assert "\nverify-recordings:\n\t@uv run python scripts/recording_hashes.py\n" in makefile


def test_untouched_recordings_pass(copy):
    assert check(copy).returncode == 0


def test_an_edited_final_answer_fails(copy):
    path = min(copy.glob("recordings/phase2/*/a01-*.jsonl"))
    text = path.read_text(encoding="utf-8")
    # The attorney's answer, which no later request hash covers.
    edited = text.replace("**Document:**", "**Document (edited):**")
    assert edited != text
    path.write_text(edited, encoding="utf-8")
    result = check(copy)
    assert result.returncode != 0
    assert path.name in result.stdout


def test_a_deleted_recording_fails(copy):
    path = next(copy.glob("recordings/phase2/*/a02-*.jsonl"))
    path.unlink()
    result = check(copy)
    assert result.returncode != 0
    assert path.name in result.stdout + result.stderr


def test_an_added_recording_is_not_listed(copy):
    (copy / "recordings" / "phase2" / "extra.jsonl").write_text("{}\n", encoding="utf-8")
    assert set(on_disk(copy)) - set(listed(copy)) == {"recordings/phase2/extra.jsonl"}
    result = check(copy)
    assert result.returncode == 1
    assert "not listed: recordings/phase2/extra.jsonl" in result.stderr


def test_a_finder_file_is_ignored(copy):
    (copy / "recordings" / ".DS_Store").write_bytes(b"x")
    assert check(copy).returncode == 0


@pytest.mark.parametrize("content", [None, "", "not a hash list\n"])
def test_a_broken_list_never_passes(copy, content):
    manifest = copy / "recordings.sha256"
    manifest.unlink() if content is None else manifest.write_text(content, encoding="utf-8")
    result = check(copy)
    assert result.returncode == 1
    assert "RECORDINGS NOT CHECKED" in result.stderr


def test_write_gives_the_committed_list(copy):
    (copy / "recordings.sha256").unlink()
    assert check(copy, "--write").returncode == 0
    committed = (ROOT / "recordings.sha256").read_text(encoding="utf-8")
    assert (copy / "recordings.sha256").read_text(encoding="utf-8") == committed


def test_git_never_converts_line_endings_in_what_the_list_pins():
    names = [min((ROOT / folder).rglob("*.json*")) for folder in FOLDERS]
    names.append(ROOT / "recordings.sha256")
    shown = subprocess.run(
        ["git", "check-attr", "text", "--", *(str(p.relative_to(ROOT)) for p in names)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert [line.rsplit(": ", 1)[1] for line in shown] == ["unset"] * 3
