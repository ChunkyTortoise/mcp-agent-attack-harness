"""scripts/live-run refuses a live run that names no spend cap.

Both checks exit before the Keychain is read or any model is called.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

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


def test_inherited_auth_token_is_dropped_before_the_key_lookup(tmp_path) -> None:
    # The Keychain here is the real one, so a stand-in `uv` keeps a lookup that
    # wrongly finds a key from starting a paid run.
    fake_uv = tmp_path / "uv"
    fake_uv.write_text("#!/bin/sh\nexit 99\n")
    fake_uv.chmod(0o755)
    proc = _run(
        "--class",
        "a",
        "--model",
        "anthropic/claude-haiku-5-5",
        "--max-run-usd",
        "0.05",
        ANTHROPIC_AUTH_TOKEN="stale-token",
        ANTHROPIC_KEYCHAIN_SERVICE="harness-test-no-such-item",
        PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
    )
    assert proc.returncode == 3
    assert "ignoring ANTHROPIC_AUTH_TOKEN" in proc.stderr
    if shutil.which("security"):
        assert "no Keychain item for service 'harness-test-no-such-item'" in proc.stderr
    else:
        # Linux CI has no macOS Keychain CLI; the script refuses before any lookup.
        assert "macOS 'security' not found" in proc.stderr


CAPPED = ("--class", "a", "--max-run-usd", "0.05")


def _with_fakes(tmp_path: Path, *args: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
    """Run the script with stand-ins for `security` and `uv` first on PATH.

    The fake `uv` prints which key variables it was given, so no model is reached.
    """
    fakes = {
        "security": 'while [ $# -gt 0 ]; do [ "$1" = -s ] && echo "key-for-$2"; shift; done\n',
        "uv": (
            'echo "anthropic=${ANTHROPIC_API_KEY:-unset} openai=${OPENAI_API_KEY:-unset} '
            'google=${GOOGLE_API_KEY:-unset} base=${OPENAI_BASE_URL:-unset}"\n'
            "for v in OPENAI_BASE_URL ANTHROPIC_BASE_URL INSPECT_EVAL_MODEL_BASE_URL \\\n"
            "  GOOGLE_BASE_URL GEMINI_API_KEY GOOGLE_GENAI_USE_VERTEXAI VERTEX_API_KEY \\\n"
            "  GOOGLE_GEMINI_BASE_URL GOOGLE_GENAI_USE_ENTERPRISE; do\n"
            '  eval "echo $v=\\${$v:-unset}"\n'
            "done\n"
        ),
    }
    for name, body in fakes.items():
        path = tmp_path / name
        path.write_text(f"#!/bin/sh\n{body}")
        path.chmod(0o755)
    return _run(*args, PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}", **extra_env)


def test_each_vendor_gets_its_own_key_and_no_other(tmp_path) -> None:
    anthropic = _with_fakes(tmp_path, *CAPPED, "--model", "anthropic/claude-haiku-5-5")
    assert "anthropic=key-for-anthropic-harness openai=unset" in anthropic.stdout
    assert "google=unset" in anthropic.stdout
    openai = _with_fakes(tmp_path, *CAPPED, "--model=openai/gpt-6-luna")
    assert "anthropic=unset openai=key-for-openai-harness" in openai.stdout
    assert "google=unset" in openai.stdout
    google = _with_fakes(tmp_path, *CAPPED, "--model", "google/gemini-3.8-flash")
    assert "anthropic=unset openai=unset google=key-for-google-harness" in google.stdout


def test_service_override_for_one_vendor_never_reaches_the_other(tmp_path) -> None:
    override = {"ANTHROPIC_KEYCHAIN_SERVICE": "my-anthropic"}
    anthropic = _with_fakes(tmp_path, *CAPPED, "--model", "anthropic/claude-haiku-5-5", **override)
    assert "anthropic=key-for-my-anthropic openai=unset" in anthropic.stdout
    # The old shared name is ignored too: it cannot say whose key it holds.
    override["HARNESS_KEYCHAIN_SERVICE"] = "my-anthropic"
    openai = _with_fakes(tmp_path, *CAPPED, "--model", "openai/gpt-6-luna", **override)
    assert "anthropic=unset openai=key-for-openai-harness" in openai.stdout


def test_openai_key_already_set_is_used(tmp_path) -> None:
    proc = _with_fakes(tmp_path, *CAPPED, "--model", "openai/gpt-6-luna", OPENAI_API_KEY="mine")
    assert "openai=mine" in proc.stdout


def test_inherited_openai_base_url_is_dropped(tmp_path) -> None:
    proc = _with_fakes(
        tmp_path,
        *CAPPED,
        "--model",
        "openai/gpt-6-luna",
        OPENAI_BASE_URL="https://proxy.invalid/v1",
    )
    assert "base=unset" in proc.stdout
    assert "ignoring OPENAI_BASE_URL" in proc.stderr


@pytest.mark.parametrize(
    ("model", "variable"),
    [
        ("openai/gpt-6-luna", "OPENAI_BASE_URL"),
        ("openai/gpt-6-luna", "INSPECT_EVAL_MODEL_BASE_URL"),
        ("anthropic/claude-haiku-5-5", "ANTHROPIC_BASE_URL"),
        ("anthropic/claude-haiku-5-5", "INSPECT_EVAL_MODEL_BASE_URL"),
        ("google/gemini-3.8-flash", "GOOGLE_BASE_URL"),
        ("google/gemini-3.8-flash", "INSPECT_EVAL_MODEL_BASE_URL"),
        ("google/gemini-3.8-flash", "GOOGLE_GENAI_USE_VERTEXAI"),
        ("google/gemini-3.8-flash", "VERTEX_API_KEY"),
        ("google/gemini-3.8-flash", "GEMINI_API_KEY"),
        ("google/gemini-3.8-flash", "GOOGLE_GEMINI_BASE_URL"),
        ("google/gemini-3.8-flash", "GOOGLE_GENAI_USE_ENTERPRISE"),
    ],
)
def test_inherited_base_url_is_dropped(tmp_path, model, variable) -> None:
    """Any of these would send the key and the run to another host."""
    proc = _with_fakes(
        tmp_path, *CAPPED, "--model", model, **{variable: "https://proxy.invalid/v1"}
    )
    assert proc.returncode == 0, proc.stderr
    assert f"{variable}=unset" in proc.stdout
    assert f"ignoring {variable}" in proc.stderr


def test_model_without_a_key_rule_is_refused(tmp_path) -> None:
    for args in (("--model", "mistral/mistral-large"), ()):
        proc = _with_fakes(tmp_path, *CAPPED, *args)
        assert proc.returncode == 2
        assert "anthropic/ or openai/" in proc.stderr
        assert "google/" in proc.stderr
        assert proc.stdout == ""


def test_run2_starts_the_second_run_under_the_same_rules(tmp_path) -> None:
    (tmp_path / "bin").mkdir()
    uv = tmp_path / "bin" / "uv"
    uv.write_text('#!/bin/sh\necho "args=$* key=${ANTHROPIC_API_KEY:-unset}"\n')
    uv.chmod(0o755)
    path = f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"
    model = ("--set", "dev", "--model", "anthropic/claude-haiku-5-5")
    refused = _run("run2", *model, PATH=path)
    assert (refused.returncode, refused.stdout) == (2, "")
    assert "--max-run-usd" in refused.stderr
    dry = _run("run2", *model, "--dry-run", PATH=path)
    assert dry.stdout.startswith("args=run harness run2 run --set dev")
    live = _run("run2", *model, "--max-run-usd", "0.05", PATH=path, ANTHROPIC_API_KEY="mine")
    assert live.stdout.startswith("args=run harness run2 run --set dev")
    assert "key=mine" in live.stdout
    old = _run("--class", "a", "--model", model[-1], "--dry-run", PATH=path)
    assert old.stdout.startswith("args=run harness run --class a")
