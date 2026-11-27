# Phase 1 decisions

## Replay format: own JSONL transcript, not Inspect AI logs

Checked on 2026-11-26 against the Inspect AI documentation:

- `eval-retry` re-runs failed or interrupted samples and calls the model again
  for anything it did not keep (https://inspect.aisi.org.uk/eval-logs.html).
- `--cache` and `CachePolicy` are a local response cache keyed on the request.
  A changed request is a cache miss that calls the API. It cannot fail on a
  change, and it does not read eval logs
  (https://inspect.aisi.org.uk/caching.html).
- No documented feature replays a log's recorded model outputs.

The harness needs replay that stops when the conversation differs from the
recording, so it keeps its own format: one JSONL file per episode with a
header (case, model, build, seed), every model call with the SHA-256 of the
request, every tool call and result, the audit log, and the scorer output.
`ReplayProvider` returns the recorded outputs in order and raises
`ReplayMismatch` on a hash difference or a length difference. Replay then
re-runs the target, the tools and the scorers, and the CLI also compares the
new scorer output with the recorded one.

Inspect AI is still the path to live models: `InspectProvider` wraps
`inspect_ai.model.get_model()`, so any provider Inspect supports can be the
model under test. Wrapping episodes as an Inspect `Task`, so results can sit
in Inspect's log viewer, is not done yet.

## MCP server: the SDK's `MCPServer`, not mcp-server-toolkit

The `mcp` package is at 2.3.0. `FastMCP` no longer exists in 2.x; the class is
`mcp.server.mcpserver.MCPServer`, and `mcp.Client` connects to a server object
in process, which is what the tests and the runner use.

mcp-server-toolkit 0.4.0 depends on the same `mcp>=2.3,<3` and would install
cleanly. What it adds (JWT and API-key auth, scope checks, caching, rate
limits, tracing) is hardening. The vulnerable target needs three plain tools
with a deliberate flaw and an audit log, so Phase 1 uses the SDK directly.
The toolkit's scope checks are a candidate for the `hardened` build and get a
second look in Phase 2. Its API was read from its README, package metadata
and security tests, not exercised.

## Scripted stand-in agents

`sim/compliant` and `sim/resistant` let the pipeline be recorded and replayed
before any money is spent. They are driven by each case's own definition and
react only to text that reached them through a tool result. Every table that
includes them says so.

## Model prices

`src/mcp_agent_attack_harness/pricing.toml` holds three candidate models from
two vendors with the source page and the date read. The three are candidates.
The pinned set is fixed in the first preregistration.
