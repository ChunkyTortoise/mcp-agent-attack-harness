.PHONY: check test smoke replay-phase1 reproduce verify-recordings list-recordings checks lint web-check

# The Python steps of .github/workflows/ci.yml, in the same order. CI also runs web-check.
# Needs gitleaks on PATH. No model calls, no network.
check:
	uv run ruff check .
	uv run ruff format --check .
	uv run pytest -q
	uv run harness replay recordings/smoke
	$(MAKE) reproduce
	gitleaks git --redact --no-banner .

test:
	uv run pytest -q

# Replays the committed recordings. No model calls, no network.
smoke:
	uv run harness replay recordings/smoke

# Replays the Phase 1 live recordings (one model, class a). No model calls, no network.
replay-phase1:
	uv run harness replay recordings/phase1

# Rebuilds the preregistration 1 table from recordings/phase2 and fails if any cell of
# results/headline.json differs. No model calls, no network.
reproduce: verify-recordings
	uv run harness reproduce

# Fails if a recording was edited or removed since it was listed. A replay takes the
# model's replies from the recording, so it cannot notice an edited final answer.
verify-recordings:
	@shasum -a 256 --check --quiet recordings.sha256

# Lists every recording again. Only for recordings that were added on purpose.
list-recordings:
	find recordings recordings-unscored -type f | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256 > recordings.sha256

# What each check on outgoing messages stops, with a scripted agent. No model calls.
checks:
	uv run harness checks

lint:
	uv run ruff check .

# Builds the static site in web/ and runs the browser, accessibility and number checks.
# Needs Node, pnpm and `pnpm --dir web exec playwright install chromium`.
web-check:
	uv run harness export-web --check
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web build
	pnpm --dir web typecheck
	pnpm --dir web test
