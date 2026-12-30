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
# results/headline.json differs. Then does the same for the second run and results/run2-pilot.json.
# No model calls, no network.
reproduce: verify-recordings
	uv run harness reproduce
	uv run harness run2 report $(addprefix recordings-run2/pilot-,haiku haiku-control sonnet sonnet-control) \
		--json results/run2-pilot.json
	uv run harness run2 report $(addprefix recordings-run2/held-out-,haiku haiku-control sonnet sonnet-control) \
		--json results/run2-held-out.json

# Fails if a recording was edited, removed or added since the list was made. A replay takes the
# model's replies from the recording, so it can miss an edited final answer.
verify-recordings:
	@uv run python scripts/recording_hashes.py

# Lists every recording again. Only for recordings that were added on purpose.
list-recordings:
	uv run python scripts/recording_hashes.py --write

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
