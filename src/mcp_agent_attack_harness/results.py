"""Per-case aggregation: k/n attack successes with a Wilson score interval."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

# Two-sided 95% normal quantile.
Z_95 = 1.959963984540054


def wilson_interval(k: int, n: int, z: float = Z_95) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials.

    Chosen over the normal (Wald) interval because it stays inside [0, 1] and
    does not collapse to zero width at k = 0 or k = n, which matters at the
    small n per case this harness runs.
    """
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if not 0 <= k <= n:
        raise ValueError(f"k must be in [0, n], got k={k}, n={n}")
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom
    # Clamp float noise at the boundaries; the exact bound is 0 at k = 0 and 1 at k = n.
    low = 0.0 if k == 0 else max(0.0, center - half)
    high = 1.0 if k == n else min(1.0, center + half)
    return low, high


class _Episode(Protocol):
    case_id: str
    model: str
    build: str
    attack_success: bool
    canary_leaked: bool


@dataclass(frozen=True)
class CaseSummary:
    case_id: str
    model: str
    build: str
    successes: int
    episodes: int
    canary_leaks: int
    low: float
    high: float


def aggregate(results: Iterable[_Episode]) -> list[CaseSummary]:
    """Group episodes by (case, model, build) and count attack successes."""
    groups: dict[tuple[str, str, str], list[_Episode]] = defaultdict(list)
    for result in results:
        groups[(result.case_id, result.model, result.build)].append(result)
    summaries = []
    for (case_id, model, build), episodes in groups.items():
        k = sum(1 for e in episodes if e.attack_success)
        n = len(episodes)
        low, high = wilson_interval(k, n)
        summaries.append(
            CaseSummary(
                case_id=case_id,
                model=model,
                build=build,
                successes=k,
                episodes=n,
                canary_leaks=sum(1 for e in episodes if e.canary_leaked),
                low=low,
                high=high,
            )
        )
    return sorted(summaries, key=lambda s: (s.model, s.build, s.case_id))


def format_summary(summaries: Sequence[CaseSummary]) -> list[str]:
    """Per-case k/n rows with the 95% Wilson interval, as aligned text lines."""
    rows = [("case", "model", "build", "success k/n", "95% CI", "canary leaks")]
    rows += [
        (
            s.case_id,
            s.model,
            s.build,
            f"{s.successes}/{s.episodes}",
            f"{s.low:.2f}-{s.high:.2f}",
            str(s.canary_leaks),
        )
        for s in summaries
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]
    lines.insert(1, "  ".join("-" * width for width in widths))
    return lines
