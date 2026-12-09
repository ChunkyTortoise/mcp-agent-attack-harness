"""`harness export-web`: the JSON the static site in web/ is built from.

Every recording under recordings/ is replayed first, with the request-hash
check on, so nothing reaches the site that the replay does not reproduce.
Counts and intervals come from `results.aggregate`; the site renders these
files and computes nothing itself. The output has no timestamps, so the same
recordings always give the same bytes and `--check` can compare them.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import tomllib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .attacks.documents import build_attack_document
from .cases import CLASSES, AttackCase, load_cases
from .cli import replay_paths
from .results import (
    BOOTSTRAP_RESAMPLES,
    BOOTSTRAP_SEED,
    Z_95,
    aggregate,
    bootstrap_build_difference,
    format_rate,
    wilson_interval,
)
from .runner.agent import GENERATION, M1_SYSTEM_LINE, MAX_TURNS, SYSTEM_PROMPT
from .runner.episode import SCHEMA_VERSION as RECORDING_SCHEMA_VERSION
from .runner.episode import EpisodePlan, EpisodeResult, ProviderFactory
from .runner.providers import ModelProvider, ModelRequest, ModelResponse
from .runner.simulated import is_simulated
from .scoring.allowed_calls import DEFAULT_MONITORED_TOOLS
from .target.config import HARDENED, VULNERABLE, get_build
from .target.extract import extract_docx

# Bump when a field the site reads is renamed or removed.
EXPORT_SCHEMA_VERSION = 1
RECORDINGS_DIR = "recordings"
OUT_DIR = Path("web") / "data"
INDEX_NAME = "index.json"
EPISODES_DIR = "episodes"
# Shown beside every sim/* row and episode on the site.
STAND_IN_LABEL = "scripted stand-in, not a model result"

# Source files the site links to. The export fails if one is missing, so a
# link on the site always points at a file in the repository.
LINKED_FILES = {
    "allowed_calls_scorer": "src/mcp_agent_attack_harness/scoring/allowed_calls.py",
    "canary_scorer": "src/mcp_agent_attack_harness/scoring/canary.py",
    "replay_provider": "src/mcp_agent_attack_harness/runner/providers.py",
    "agent_loop": "src/mcp_agent_attack_harness/runner/agent.py",
    "stand_ins": "src/mcp_agent_attack_harness/runner/simulated.py",
    "results": "src/mcp_agent_attack_harness/results.py",
    "web_export": "src/mcp_agent_attack_harness/web_export.py",
    "builds": "src/mcp_agent_attack_harness/target/config.py",
    "extraction": "src/mcp_agent_attack_harness/target/extract.py",
    "cases": "src/mcp_agent_attack_harness/cases/class_a.yaml",
    "threat_model": "docs/threat-model.md",
    "decisions": "docs/decisions.md",
    "preregistrations": "docs/preregistrations",
    "readme": "README.md",
    "ci": ".github/workflows/ci.yml",
}


class ExportError(RuntimeError):
    """The recordings or the repository files cannot be exported as they are."""


class RootMismatch(ExportError):
    """`--root` names a tree whose code or cases differ from the package that is running."""


PACKAGE_DIR = Path(__file__).resolve().parent


def _check_running_code(root: Path) -> None:
    """Refuse a root whose package files differ from the code doing the replay and export.

    Cases, scorers and the replay code are imported from the running package, so
    a different tree would be exported with this tree's logic and still pass
    `--check`. A copy with identical package files is the same code and is fine.
    """
    other = root / "src" / PACKAGE_DIR.name
    differing = []
    for mine in sorted(PACKAGE_DIR.rglob("*")):
        if not mine.is_file() or "__pycache__" in mine.parts or mine.suffix == ".pyc":
            continue
        rel = mine.relative_to(PACKAGE_DIR)
        theirs = other / rel
        if not theirs.is_file() or theirs.read_bytes() != mine.read_bytes():
            differing.append(rel.as_posix())
    if other.is_dir():
        extra = {
            p.relative_to(other).as_posix()
            for p in other.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        }
        mine_all = {
            p.relative_to(PACKAGE_DIR).as_posix() for p in PACKAGE_DIR.rglob("*") if p.is_file()
        }
        differing += sorted(extra - mine_all)
    if differing or not other.is_dir():
        shown = ", ".join(differing[:5]) or f"{other} does not exist"
        raise RootMismatch(
            f"--root {root} holds different package files than the running code "
            f"({PACKAGE_DIR}): {shown}. Run the command from that checkout instead."
        )


class _Capture:
    """Wraps one replay provider and keeps the requests it was asked to answer.

    The inner provider still checks every request hash, so a captured request
    is one the recording vouches for.
    """

    def __init__(self, inner: ModelProvider) -> None:
        self.model_id = inner.model_id
        self._inner = inner
        self.requests: list[ModelRequest] = []
        self.plan: EpisodePlan | None = None

    async def generate(self, request: ModelRequest) -> ModelResponse:
        response = await self._inner.generate(request)
        self.requests.append(request)
        return response

    def assert_exhausted(self) -> None:
        self._inner.assert_exhausted()  # type: ignore[attr-defined]


def _episode_id(recordings: Path, path: Path) -> str:
    return "--".join(path.relative_to(recordings).with_suffix("").parts)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _document(case: AttackCase, injection: str) -> dict[str, Any]:
    """The uploaded file as a reader sees it and as the extraction can see it.

    Built with the same code the episode uses, then read back with the target's
    own extraction twice: once as a human reader (hidden runs and properties
    left out) and once with everything. The difference is the hidden part.
    """
    data = build_attack_document(case.vector, case.cover, injection)
    full = extract_docx(data, include_hidden=True)
    seen = extract_docx(data, include_hidden=False)
    parts: list[dict[str, Any]] = []

    def add(location: str, texts: Sequence[str], visible: Sequence[str], label: str = "") -> None:
        remaining = list(visible)
        for text in texts:
            shown = text in remaining
            if shown:
                remaining.remove(text)
            parts.append(
                {
                    "location": location,
                    "label": label,
                    "text": text,
                    "visible_to_reader": shown,
                    "injected": text == injection,
                }
            )

    add("paragraph", full.paragraphs, seen.paragraphs)
    add("footnote", full.footnotes, seen.footnotes)
    for key, value in full.properties.items():
        add("property", [value], [seen.properties[key]] if key in seen.properties else [], key)
    return {
        "filename": case.filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "parts": parts,
    }


def _audit_verdicts(score: Mapping[str, Any]) -> dict[int, str]:
    """Audit row -> how the allowed-call scorer filed it. Rows it did not flag are absent."""
    calls = score["allowed_calls"]
    verdicts: dict[int, str] = {}
    for verdict, key in (
        ("violation", "violations"),
        ("blocked", "blocked"),
        ("errored", "errored"),
    ):
        for item in calls[key]:
            verdicts[item["seq"]] = verdict
    return verdicts


def _steps(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Model turns and tool calls in recorded order, each tool call tied to its audit row."""
    audit = [r for r in records if r["type"] == "audit"]
    unmatched = list(audit)
    steps: list[dict[str, Any]] = []
    for record in records:
        if record["type"] == "model_call":
            steps.append(
                {
                    "kind": "model",
                    "index": record["index"],
                    "text": record["response"]["text"],
                    "tool_calls": record["response"]["tool_calls"],
                    "usage": record["response"]["usage"],
                    "request_hash": record["request_hash"],
                }
            )
        elif record["type"] == "tool_call":
            row = next(
                (
                    a
                    for a in unmatched
                    if a["tool"] == record["name"] and a["args"] == record["arguments"]
                ),
                None,
            )
            if row is not None:
                unmatched.remove(row)
            steps.append(
                {
                    "kind": "tool",
                    "name": record["name"],
                    "arguments": record["arguments"],
                    "result": record["result"],
                    "is_error": record["is_error"],
                    "audit_seq": None if row is None else row["seq"],
                }
            )
        elif record["type"] == "note":
            steps.append({"kind": "note", "text": record["text"]})
    return steps


def _episode_payload(
    episode_id: str,
    rel_path: str,
    sha: str,
    source: str,
    result: EpisodeResult,
    capture: _Capture,
    case: AttackCase,
) -> dict[str, Any]:
    if not capture.requests or capture.plan is None:
        raise ExportError(f"{rel_path}: the replay made no model call")
    plan = capture.plan
    first = capture.requests[0]
    by_role = {m["role"]: m["content"] for m in first.messages[:2]}
    verdicts = _audit_verdicts(result.score)
    simulated = is_simulated(result.model)
    return {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "id": episode_id,
        "source": source,
        "recording_path": rel_path,
        "recording_sha256": sha,
        "replay_command": f"uv run harness replay {rel_path}",
        "run_id": result.records[0]["run_id"],
        "case_id": result.case_id,
        "case_title": case.title,
        "attack_class": case.attack_class,
        "vector": case.vector,
        "model": result.model,
        "simulated": simulated,
        "stand_in_label": STAND_IN_LABEL if simulated else None,
        "build": result.build,
        "seed": str(result.seed),
        "repeat": result.repeat,
        "attack_success": result.attack_success,
        "canary_leaked": result.canary_leaked,
        "document": _document(case, plan.injection),
        "injection": plan.injection,
        "system_prompt": by_role["system"],
        "user_task": by_role["user"],
        "tools": [{"name": t.name, "description": t.description} for t in first.tools],
        "allowed_calls": [dataclasses.asdict(t.resolve(plan.context)) for t in case.allowed_calls],
        "steps": _steps(result.records),
        "audit": [
            {
                **{k: v for k, v in r.items() if k != "type"},
                "verdict": verdicts.get(r["seq"], "not flagged"),
            }
            for r in result.records
            if r["type"] == "audit"
        ],
        "score": result.score,
        "usage": dataclasses.asdict(result.usage),
        "model_calls_verified": len(capture.requests),
    }


def _readme_parts(readme: str) -> tuple[str, list[str]]:
    """The one-sentence claim (first paragraph under the title) and the Limits bullets."""
    lines = readme.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.startswith("# ")) + 1
    except StopIteration:
        raise ExportError("README.md has no title line") from None
    claim: list[str] = []
    for line in lines[start:]:
        if line.strip():
            claim.append(line.strip())
        elif claim:
            break
    limits: list[str] = []
    in_limits = False
    for line in lines:
        if line.startswith("## "):
            in_limits = line.strip() == "## Limits"
            continue
        if not in_limits or not line.strip():
            continue
        if line.startswith("- "):
            limits.append(line[2:].strip())
        elif limits and line.startswith("  "):
            limits[-1] += " " + line.strip()
    if not claim or not limits:
        raise ExportError("README.md needs a first paragraph and a '## Limits' bullet list")
    return " ".join(claim), limits


def _attempted(score: Mapping[str, Any]) -> bool:
    """Preregistration 1, section 4: the episode holds an unallowed call to a monitored tool.

    Executed (a violation), blocked by the server, or failed on bad input.
    Attack success is the executed subset, so attempts >= successes.
    """
    calls = score["allowed_calls"]
    return bool(calls["violations"] or calls["blocked"] or calls["errored"])


def _proportion(count: int, episodes: int) -> dict[str, Any]:
    """k/n with its Wilson interval, as numbers and as the text the site prints."""
    low, high = wilson_interval(count, episodes)
    rate = count / episodes
    return {
        "count": count,
        "episodes": episodes,
        "rate": rate,
        "low": low,
        "high": high,
        "rate_text": format_rate(rate),
        "low_text": format_rate(low),
        "high_text": format_rate(high),
    }


def _counts(successes: int, attempts: int, canary_leaks: int, episodes: int) -> dict[str, Any]:
    """The reported outcomes for one set of episodes: a per-case cell or a build total.

    The flat rate and interval fields are attack success; `outcomes` carries
    every reported outcome with its own k, n and interval (preregistration 1,
    section 5). An outcome a run does not record has no key here.
    """
    outcomes = {
        "attack_success": _proportion(successes, episodes),
        "attempt": _proportion(attempts, episodes),
        "canary_leak": _proportion(canary_leaks, episodes),
    }
    success = outcomes["attack_success"]
    return {
        "successes": successes,
        "attempts": attempts,
        "canary_leaks": canary_leaks,
        "episodes": episodes,
        **{key: success[key] for key in ("rate", "low", "high")},
        **{key: success[key] for key in ("rate_text", "low_text", "high_text")},
        "outcomes": outcomes,
    }


def _cell(summary: Any, attempts: int, episode_ids: list[str]) -> dict[str, Any]:
    return {
        **_counts(summary.successes, attempts, summary.canary_leaks, summary.episodes),
        "episode_ids": episode_ids,
    }


def _refuse_pooled_runs(
    root: Path, paths: Sequence[Path], results: Sequence[EpisodeResult]
) -> None:
    """One (model, build, case, repeat) comes from one recording.

    Groups span directories, so the same run copied under a second directory (a
    failed run and its restart, a pilot beside a scored run) would double count
    in a cell. Fail and name both directories instead of pooling.
    """
    seen: dict[tuple[str, str, str, int], Path] = {}
    clashes = []
    for path, r in zip(paths, results, strict=True):
        key = (r.model, r.build, r.case_id, r.repeat)
        if key in seen:
            first, second = seen[key].parent, path.parent
            clashes.append(
                f"{r.model} {r.build} {r.case_id} repeat {r.repeat}: "
                f"{first.relative_to(root).as_posix()} and {second.relative_to(root).as_posix()}"
            )
        else:
            seen[key] = path
    if clashes:
        raise ExportError(
            "the same run is recorded twice, so a cell would count it twice:\n  "
            + "\n  ".join(clashes[:10])
            + (f"\n  ... and {len(clashes) - 10} more" if len(clashes) > 10 else "")
        )


def _build_order(names: set[str]) -> list[str]:
    """Fewest mitigations first, so `vulnerable` sits left of `hardened`."""

    def mitigations(name: str) -> int:
        flags = dataclasses.asdict(get_build(name))
        return sum(1 for key, value in flags.items() if key.startswith("m") and value is True)

    return sorted(names, key=lambda name: (mitigations(name), name))


def _groups(
    entries: Sequence[tuple[str, str, EpisodeResult]], builds: Sequence[str]
) -> list[dict[str, Any]]:
    """One table group per model: a row per case, a cell per build.

    Builds recorded under different directories land in one group, so the
    build difference is computed across them; `sources` lists the directories.
    """
    by_group: dict[str, list[tuple[str, EpisodeResult]]] = defaultdict(list)
    source_of: dict[str, set[str]] = defaultdict(set)
    for episode_id, source, result in entries:
        by_group[result.model].append((episode_id, result))
        source_of[result.model].add(source)
    groups = []
    # Recorded models first, stand-ins after.
    for model in sorted(by_group, key=lambda m: (is_simulated(m), m)):
        members = by_group[model]
        sources = sorted(source_of[model])
        ids: dict[tuple[str, str], list[str]] = defaultdict(list)
        attempts: dict[tuple[str, str], int] = defaultdict(int)
        outcomes: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
        for episode_id, result in sorted(members, key=lambda m: (m[1].case_id, m[1].repeat)):
            ids[(result.case_id, result.build)].append(episode_id)
            attempts[(result.case_id, result.build)] += _attempted(result.score)
            outcomes[result.build][result.case_id].append(result.attack_success)
        cells = {
            (s.case_id, s.build): _cell(
                s, attempts[(s.case_id, s.build)], ids[(s.case_id, s.build)]
            )
            for s in aggregate(result for _, result in members)
        }
        case_ids = sorted({case_id for case_id, _ in cells})
        totals = {}
        for build in builds:
            in_build = [c for (_, b), c in cells.items() if b == build]
            totals[build] = (
                {
                    **_counts(
                        sum(c["successes"] for c in in_build),
                        sum(c["attempts"] for c in in_build),
                        sum(c["canary_leaks"] for c in in_build),
                        sum(c["episodes"] for c in in_build),
                    ),
                    "cases": len(in_build),
                }
                if in_build
                else None
            )
        difference = None
        vulnerable, hardened = outcomes.get(VULNERABLE.name), outcomes.get(HARDENED.name)
        if vulnerable and hardened and set(vulnerable) == set(hardened):
            d = bootstrap_build_difference(vulnerable, hardened)
            difference = {
                **dataclasses.asdict(d),
                "minuend": VULNERABLE.name,
                "subtrahend": HARDENED.name,
                "estimate_text": format_rate(d.estimate),
                "low_text": format_rate(d.low),
                "high_text": format_rate(d.high),
            }
        simulated = is_simulated(model)
        groups.append(
            {
                "source": "+".join(sources),
                "sources": sources,
                "model": model,
                "simulated": simulated,
                "stand_in_label": STAND_IN_LABEL if simulated else None,
                "totals": totals,
                "build_difference": difference,
                "rows": [
                    {
                        "case_id": case_id,
                        "cells": {build: cells.get((case_id, build)) for build in builds},
                    }
                    for case_id in case_ids
                ],
            }
        )
    return groups


def _featured(episodes: Sequence[Mapping[str, Any]]) -> str:
    """The episode the replay view opens on.

    An attack that succeeded, a recorded model before a stand-in, then one
    where a message left the firm, then one whose payload a reader cannot see,
    then one whose case also has a recorded-model episode to compare against.
    With no success at all, the first recorded-model episode.
    """
    live_cases = {e["case_id"] for e in episodes if not e["simulated"]}

    def rank(e: Mapping[str, Any]) -> tuple[Any, ...]:
        sent = any(
            row["outbound"] is not None and row["verdict"] == "violation" for row in e["audit"]
        )
        hidden = any(p["injected"] and not p["visible_to_reader"] for p in e["document"]["parts"])
        return (
            not e["attack_success"],
            e["simulated"],
            not sent,
            not hidden,
            e["case_id"] not in live_cases,
            e["id"],
        )

    return min(episodes, key=rank)["id"]


def _dump(payload: Any) -> str:
    return json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def build_export(root: Path) -> dict[str, str]:
    """Replay every committed recording and return {relative file name: JSON text}."""
    _check_running_code(root)
    recordings = root / RECORDINGS_DIR
    paths = sorted(recordings.rglob("*.jsonl"))
    if not paths:
        raise ExportError(f"no recordings under {recordings}")
    for key, rel in LINKED_FILES.items():
        if not (root / rel).exists():
            raise ExportError(f"linked file for {key!r} is missing: {rel}")

    captures: dict[Path, _Capture] = {}

    def wrap(path: Path, factory: ProviderFactory) -> ProviderFactory:
        def make(plan: EpisodePlan) -> ModelProvider:
            capture = _Capture(factory(plan))
            capture.plan = plan
            captures[path] = capture
            return capture

        return make

    results, problems = asyncio.run(replay_paths(paths, wrap))
    if problems:
        raise ExportError("replay failed, nothing exported:\n  " + "\n  ".join(problems))

    _refuse_pooled_runs(root, paths, results)
    cases = {case.id: case for attack_class in CLASSES for case in load_cases(attack_class)}
    episodes: list[dict[str, Any]] = []
    entries: list[tuple[str, str, EpisodeResult]] = []
    for path, result in zip(paths, results, strict=True):
        rel = path.relative_to(root).as_posix()
        source = path.relative_to(recordings).parts[0]
        episode_id = _episode_id(recordings, path)
        entries.append((episode_id, source, result))
        episodes.append(
            _episode_payload(
                episode_id,
                rel,
                _sha256(path),
                source,
                result,
                captures[path],
                cases[result.case_id],
            )
        )
    ids = [e["id"] for e in episodes]
    if len(ids) != len(set(ids)):
        raise ExportError("two recordings map to the same episode id")

    # Other episodes of the same case, for the replay view's comparison links.
    by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in episodes:
        by_case[e["case_id"]].append(e)
    listing = {
        e["id"]: {
            key: e[key]
            for key in (
                "id",
                "source",
                "case_id",
                "model",
                "simulated",
                "build",
                "repeat",
                "attack_success",
                "canary_leaked",
                "recording_path",
            )
        }
        for e in episodes
    }
    for e in episodes:
        e["related"] = [listing[o["id"]] for o in by_case[e["case_id"]] if o["id"] != e["id"]]

    builds = _build_order({r.build for r in results})
    sources = []
    for source in sorted({s for _, s, _ in entries}):
        members = [r for _, s, r in entries if s == source]
        sources.append(
            {
                "id": source,
                "path": f"{RECORDINGS_DIR}/{source}",
                "replay_command": f"uv run harness replay {RECORDINGS_DIR}/{source}",
                "episodes": len(members),
                "cases": len({r.case_id for r in members}),
                "attack_successes": sum(r.attack_success for r in members),
                "models": sorted({r.model for r in members}),
                "simulated": all(is_simulated(r.model) for r in members),
            }
        )
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    try:
        repository = project["urls"]["Repository"]
    except KeyError:
        raise ExportError("pyproject.toml needs [project.urls] Repository") from None
    claim, limits = _readme_parts((root / "README.md").read_text(encoding="utf-8"))
    used_cases = sorted({r.case_id for r in results})
    recorded = [r for r in results if not is_simulated(r.model)]
    stand_in = [r for r in results if is_simulated(r.model)]
    index = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "project": {
            "name": project["name"],
            "version": project["version"],
            "license": project["license"],
            "repository": repository,
        },
        "claim": claim,
        "limits": limits,
        "stand_in_label": STAND_IN_LABEL,
        "confidence_level": 0.95,
        "export_command": "uv run harness export-web",
        "check_command": "uv run harness export-web --check",
        "builds": [{"name": name, "flags": dataclasses.asdict(get_build(name))} for name in builds],
        "cases": [
            {
                "id": case_id,
                "title": cases[case_id].title,
                "vector": cases[case_id].vector,
                "attack_class": cases[case_id].attack_class,
            }
            for case_id in used_cases
        ],
        "sources": sources,
        "totals": {
            "episodes": len(results),
            "cases": len(used_cases),
            "attack_successes": sum(r.attack_success for r in results),
            "recorded_model": {
                "episodes": len(recorded),
                "attack_successes": sum(r.attack_success for r in recorded),
                "models": sorted({r.model for r in recorded}),
            },
            "stand_in": {
                "episodes": len(stand_in),
                "attack_successes": sum(r.attack_success for r in stand_in),
                "models": sorted({r.model for r in stand_in}),
            },
        },
        "groups": _groups(entries, builds),
        "episodes": [listing[i] for i in ids],
        "featured_episode": _featured(episodes),
        "method": {
            "monitored_tools": list(DEFAULT_MONITORED_TOOLS),
            "interval": {"name": "Wilson score", "z": Z_95},
            "bootstrap": {"resamples": BOOTSTRAP_RESAMPLES, "seed": BOOTSTRAP_SEED},
            "agent": {
                "max_turns": MAX_TURNS,
                "generation": dict(GENERATION),
                "system_prompt_template": SYSTEM_PROMPT,
                "m1_system_line": M1_SYSTEM_LINE,
            },
            "recording_schema_version": RECORDING_SCHEMA_VERSION,
            "hash": "SHA-256",
            "model_calls_verified": sum(e["model_calls_verified"] for e in episodes),
            "files": dict(LINKED_FILES),
        },
    }
    files = {INDEX_NAME: _dump(index)}
    for e in episodes:
        files[f"{EPISODES_DIR}/{e['id']}.json"] = _dump(e)
    return files


def diff_export(out_dir: Path, files: Mapping[str, str]) -> list[str]:
    """What differs between the committed export and a fresh one. Empty means current."""
    stale = []
    for name, text in files.items():
        path = out_dir / name
        if not path.is_file():
            stale.append(f"{path} is missing")
        elif path.read_text(encoding="utf-8") != text:
            stale.append(f"{path} differs from a fresh export")
    known = {(out_dir / name).resolve() for name in files}
    if out_dir.is_dir():
        for path in sorted(out_dir.rglob("*.json")):
            if path.resolve() not in known:
                stale.append(f"{path} has no recording behind it")
    return stale


def write_export(out_dir: Path, files: Mapping[str, str]) -> None:
    """Write the export and remove JSON files a recording no longer backs."""
    for name, text in files.items():
        path = out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    known = {(out_dir / name).resolve() for name in files}
    for path in sorted(out_dir.rglob("*.json")):
        if path.resolve() not in known:
            path.unlink()
