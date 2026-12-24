"""CI runs third-party code, so what it downloads is fixed: actions by commit, gitleaks by hash."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")


def test_every_action_is_pinned_to_a_full_commit_with_its_version_named():
    uses = [
        (path.name, line.split("uses:", 1)[1].strip())
        for path in sorted(WORKFLOWS.glob("*.y*ml"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if "uses:" in line
    ]
    assert uses
    pinned = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
    assert [use for use in uses if not pinned.fullmatch(use[1])] == []


def test_gitleaks_is_checked_against_a_fixed_hash_before_it_is_unpacked():
    assert re.search(r'GITLEAKS_SHA256: "[0-9a-f]{64}"', CI)
    download, check, unpack = (
        CI.index(step) for step in ("curl -sSfL", "sha256sum --check --strict", "tar -xzf")
    )
    assert download < check < unpack


def test_ci_builds_the_site_and_runs_its_browser_checks():
    assert re.search(r"^\s+run: make web-check$", CI, re.MULTILINE)
