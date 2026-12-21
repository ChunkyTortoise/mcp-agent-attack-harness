"""scripts/store-key saves the whole key typed at its prompt, and nothing else.

Every test puts a stand-in `security` first on PATH, so the real Keychain is
never read or written.
"""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "store-key"
OPENAI_KEY = "sk-proj-" + "aB3_-" * 40
ANTHROPIC_KEY = "sk-ant-" + "aB3_-" * 20
GOOGLE_KEY = "AIza" + "aB3_-" * 7
# AI Studio now issues keys with this prefix.
GOOGLE_AUTH_KEY = "AQ." + "aB3_-" * 10

# Records its arguments, and keeps the last password given to `security -i`.
FAKE_SECURITY = """#!/bin/sh
echo "$*" >> "$FAKE_DIR/args"
case "$1" in
  -i)
    cat > "$FAKE_DIR/stdin"
    sed -n 's/.* -w "\\(.*\\)"$/\\1/p' "$FAKE_DIR/stdin" > "$FAKE_DIR/item"
    ;;
  find-generic-password) cat "$FAKE_DIR/item" ;;
esac
"""


def _store(tmp_path: Path, typed: str, *args: str, security: str = FAKE_SECURITY, **env: str):
    fake = tmp_path / "security"
    fake.write_text(security)
    fake.chmod(0o755)
    base = {k: v for k, v in os.environ.items() if not k.endswith("_KEYCHAIN_SERVICE")}
    base |= {"USER": "tester", "FAKE_DIR": str(tmp_path)}
    base |= {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"} | env
    return subprocess.run(
        [str(SCRIPT), *args], input=typed, capture_output=True, text=True, env=base, timeout=60
    )


@pytest.mark.parametrize(
    ("vendor", "key"),
    [
        ("openai", OPENAI_KEY),
        ("anthropic", ANTHROPIC_KEY),
        ("google", GOOGLE_KEY),
        ("google", GOOGLE_AUTH_KEY),
    ],
)
def test_whole_key_is_stored_and_never_shown(tmp_path, vendor, key) -> None:
    proc = _store(tmp_path, f"  {key} \n", vendor)
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "item").read_text().strip() == key
    assert f'-s "{vendor}-harness"' in (tmp_path / "stdin").read_text()
    # Arguments are visible in the process list, so the key must not be one.
    assert key not in (tmp_path / "args").read_text()
    assert key not in proc.stdout + proc.stderr


@pytest.mark.parametrize(
    ("vendor", "typed"),
    [
        ("openai", ""),
        ("openai", "\n"),
        ("openai", "scripts/store-key openai\n"),
        ("openai", f"{ANTHROPIC_KEY}\n"),
        ("google", f"{OPENAI_KEY}\n"),
        ("openai", f"{GOOGLE_KEY}\n"),
        ("google", "AIzaShort\n"),
        ("google", "AQ.short\n"),
        ("openai", f"{GOOGLE_AUTH_KEY}\n"),
        ("anthropic", f"{OPENAI_KEY}\n"),
        ("openai", 'sk-proj-abc" -s "other\n'),
    ],
)
def test_anything_but_that_vendors_key_is_refused(tmp_path, vendor, typed) -> None:
    proc = _store(tmp_path, typed, vendor)
    assert proc.returncode == 2
    assert "nothing was stored" in proc.stderr
    assert not (tmp_path / "args").exists()


def test_a_key_that_does_not_read_back_is_an_error(tmp_path) -> None:
    # `security -i` exits 0 even when the command inside it fails.
    proc = _store(tmp_path, f"{OPENAI_KEY}\n", "openai", security="#!/bin/sh\nexit 0\n")
    assert proc.returncode == 3
    assert "did not read back" in proc.stderr


def test_service_override_matches_live_run(tmp_path) -> None:
    proc = _store(tmp_path, f"{OPENAI_KEY}\n", "openai", OPENAI_KEYCHAIN_SERVICE="my-openai")
    assert proc.returncode == 0, proc.stderr
    assert '-s "my-openai"' in (tmp_path / "stdin").read_text()


def test_unknown_vendor_is_refused(tmp_path) -> None:
    assert _store(tmp_path, f"{OPENAI_KEY}\n", "google").returncode == 2
    assert _store(tmp_path, f"{OPENAI_KEY}\n").returncode == 2
