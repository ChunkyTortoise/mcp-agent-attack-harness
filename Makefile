.PHONY: check test smoke replay-phase1 reproduce lint

# The same offline steps as .github/workflows/ci.yml, in the same order.
# Needs gitleaks on PATH. No model calls, no network.
check:
	uv run ruff check .
	uv run ruff format --check .
	uv run pytest -q
	uv run harness replay recordings/smoke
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
reproduce:
	uv run harness reproduce

lint:
	uv run ruff check .
