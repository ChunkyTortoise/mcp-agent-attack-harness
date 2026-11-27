.PHONY: test smoke lint

test:
	uv run pytest -q

# Replays the committed recordings. No model calls, no network.
smoke:
	uv run harness replay recordings/smoke

lint:
	uv run ruff check .
