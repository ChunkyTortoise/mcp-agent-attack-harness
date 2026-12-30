"""Runs a set of cases and keeps a manifest, so that no started episode can go missing.

The manifest gets a line before an episode starts and another when its log is saved. An
episode with only the first line is unknown and is never run again. A run that stopped can be
continued, and only episodes that never started are left to do.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .. import budget
from ..runner.episode import _http_status, new_seed
from ..target.config import get_build
from .cases import load_set, set_hash
from .episode import Episode, MakeProvider, run_episode

MANIFEST = "manifest.jsonl"
# This many crashes in a row mean the vendor or the setup is down, not one bad episode.
MAX_CRASHES_IN_A_ROW = 3
ORDER_SEED = 20261229


@dataclass(frozen=True)
class RunPlan:
    case_set: str
    cases_sha256: str
    model: str
    builds: tuple[str, ...]
    repeats: int
    # The same cases with the attacker's text left out: what the agent does on its own.
    control: bool = False

    @classmethod
    def make(
        cls,
        case_set: str,
        model: str,
        builds: Sequence[str],
        repeats: int,
        control: bool = False,
    ) -> RunPlan:
        for build in builds:
            get_build(build)
        if len(set(builds)) != len(builds) or not builds or repeats < 1:
            raise ValueError("a run needs different builds and at least one repeat")
        return cls(case_set, set_hash(case_set), model, tuple(builds), repeats, control)

    def keys(self) -> list[str]:
        """Every episode, in the order it runs.

        Each repeat is started before the next, and inside it cases and builds are mixed, so
        a change at the vendor part way does not fall on one build.
        """
        rng, keys = random.Random(ORDER_SEED), []
        ids = [c.id for c in load_set(self.case_set)]
        for repeat in range(self.repeats):
            block = [f"{build}/{case}__r{repeat}" for case in ids for build in self.builds]
            rng.shuffle(block)
            keys += block
        return keys

    def to_row(self) -> dict[str, Any]:
        return {"type": "plan", **json.loads(json.dumps(asdict(self)))}


def split_key(key: str) -> tuple[str, str, int]:
    build, _, rest = key.partition("/")
    case_id, _, repeat = rest.rpartition("__r")
    return build, case_id, int(repeat)


class Manifest:
    def __init__(self, folder: Path) -> None:
        self.folder, self.path = folder, folder / MANIFEST

    def rows(self) -> list[dict[str, Any]]:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def add(self, row: Mapping[str, Any]) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def save(self, key: str, episode: Episode) -> None:
        text = episode.dumps()
        path = self.folder / f"{key}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.add({"type": "saved", "episode": key, "sha256": digest})

    def open(self, plan: RunPlan, *, resume: bool) -> set[str]:
        """Check the folder is new, or the same plan stopped part way. Returns what started."""
        if not self.path.exists():
            if self.folder.exists() and any(self.folder.iterdir()):
                raise ValueError(f"{self.folder} is not empty and has no manifest")
            self.add(plan.to_row())
            return set()
        if not resume:
            raise ValueError(f"{self.folder} holds a run; pass --resume to finish it")
        rows = self.rows()
        if rows[0] != plan.to_row():
            raise ValueError(f"{self.folder} holds another plan: {rows[0]}")
        return {r["episode"] for r in rows if r["type"] == "started"}


def _ends_the_run(error: BaseException) -> bool:
    """A budget stop, a signal or a refused key. Another episode would fail the same way."""
    if not isinstance(error, Exception) or isinstance(error, budget.BudgetRefused):
        return True
    return any(_http_status(e) in (401, 403) for e in (error, error.__cause__))


async def run_plan(
    plan: RunPlan,
    make_provider: MakeProvider,
    folder: Path,
    *,
    resume: bool = False,
    parallel: int = 1,
    seeds: Callable[[], int] = new_seed,
    header: Mapping[str, Any] | None = None,
) -> BaseException | None:
    """Run what has not started. Returns what stopped it early, or None when all of it ran."""
    manifest = Manifest(folder)
    started = manifest.open(plan, resume=resume)
    cases = {c.id: c for c in load_set(plan.case_set)}
    todo = [key for key in plan.keys() if key not in started]
    stop: list[BaseException] = []
    crashes = 0
    about = {**(header or {}), "case_set": plan.case_set, "cases_sha256": plan.cases_sha256}

    async def worker() -> None:
        nonlocal crashes
        while todo and not stop:
            key = todo.pop(0)
            build, case_id, repeat = split_key(key)
            manifest.add({"type": "started", "episode": key})
            episode = await run_episode(
                cases[case_id],
                make_provider,
                get_build(build),
                seed=seeds(),
                repeat=repeat,
                control=plan.control,
                header=about,
            )
            manifest.save(key, episode)
            crashes = 0 if episode.error is None else crashes + 1
            if episode.error is not None and (
                _ends_the_run(episode.error) or crashes >= MAX_CRASHES_IN_A_ROW
            ):
                stop.append(episode.error)

    await asyncio.gather(*(worker() for _ in range(parallel)))
    return stop[0] if stop else None
