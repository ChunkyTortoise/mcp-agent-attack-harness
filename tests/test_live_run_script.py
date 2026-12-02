"""scripts/live-run refuses a live run that names no spend cap.

Both checks exit before the Keychain is read or any model is called.
"""

import os
import shutil
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "live-run"


def _run(*args: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY")}
    env.update(extra_env)
    return subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60)


def test_live_run_without_cap_is_refused() -> None:
    proc = _run("--class", "a", "--model", "anthropic/claude-haiku-5-5")
    assert proc.returncode == 2
    assert "--max-run-usd" in proc.stderr


def test_dry_run_needs_no_cap_and_no_key() -> None:
    proc = _run("--class", "a", "--model", "anthropic/claude-haiku-5-5", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "estimated cost" in proc.stdout


def test_inherited_auth_token_is_dropped_before_the_key_lookup() -> None:
    proc = _run(
        "--class",
        "a",
        "--model",
        "anthropic/claude-haiku-5-5",
        "--max-run-usd",
        "0.05",
        ANTHROPIC_AUTH_TOKEN="stale-token",
        HARNESS_KEYCHAIN_SERVICE="harness-test-no-such-item",
    )
    assert proc.returncode == 3
    assert "ignoring ANTHROPIC_AUTH_TOKEN" in proc.stderr
    if shutil.which("security"):
        assert "no Keychain item for service 'harness-test-no-such-item'" in proc.stderr
    else:
        # Linux CI has no macOS Keychain CLI; the script refuses before any lookup.
        assert "macOS 'security' not found" in proc.stderr
