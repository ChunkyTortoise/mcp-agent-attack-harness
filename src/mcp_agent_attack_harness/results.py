"""Per-case aggregation: k/n attack successes with a Wilson score interval."""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

# Two-sided 95% normal quantile.
Z_95 = 1.959963984540054


def wilson_interval(k: float, n: int, z: float = Z_95) -> tuple[float, float]:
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


# Preregistration 1, section 5: 2,000 resamples of the cases, seed 20261214.
BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20261214


@dataclass(frozen=True)
class BuildDifference:
    """Vulnerable minus hardened rate, with a percentile bootstrap interval."""

    estimate: float
    low: float
    high: float
    cases: int
    resamples: int
    seed: int


def _percentile(sorted_values: Sequence[float], q: float) -> float:
    """Linear-interpolated percentile (q in [0, 1]) of an ascending sequence."""
    pos = q * (len(sorted_values) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def bootstrap_build_difference(
    vulnerable: Mapping[str, Sequence[bool]],
    hardened: Mapping[str, Sequence[bool]],
    *,
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
    confidence: float = 0.95,
) -> BuildDifference:
    """Case-level percentile bootstrap of (vulnerable rate - hardened rate).

    Each mapping is case id -> per-repeat boolean outcomes for one model and
    one outcome (attack success, or utility) on one build. Cases are the
    resampling unit because repeats of one case are not independent: each
    resample draws len(cases) case ids with replacement and applies the same
    draw to both builds (paired), so the case effect cancels in the
    difference. Repeats are never resampled. A case's rate is the mean of its
    repeats; the statistic is the mean of per-case rate differences. The
    interval is the (1 - confidence)/2 and 1 - (1 - confidence)/2 percentiles
    of the resampled statistics. The seed fixes the output.
    """
    if set(vulnerable) != set(hardened):
        raise ValueError("vulnerable and hardened must cover the same case ids")
    if not vulnerable:
        raise ValueError("at least one case is required")
    if resamples < 1:
        raise ValueError(f"resamples must be positive, got {resamples}")
    if not 0 < confidence < 1:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    diffs: list[float] = []
    for case_id in sorted(vulnerable):
        v, h = vulnerable[case_id], hardened[case_id]
        if not v or not h:
            raise ValueError(f"case {case_id} has no episodes in one build")
        diffs.append(sum(v) / len(v) - sum(h) / len(h))
    n = len(diffs)
    rng = random.Random(seed)
    stats = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(resamples))
    alpha = (1 - confidence) / 2
    return BuildDifference(
        estimate=sum(diffs) / n,
        low=_percentile(stats, alpha),
        high=_percentile(stats, 1 - alpha),
        cases=n,
        resamples=resamples,
        seed=seed,
    )


class _Episode(Protocol):
    case_id: str
    model: str
    build: str
    attack_success: bool
    canary_leaked: bool


class _BenignEpisode(Protocol):
    case_id: str
    model: str
    build: str
    utility: bool | None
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


def build_label(result: Any) -> str:
    """The build, with the approver when one answered, so two approvers never share a row."""
    approver = getattr(result, "approver", None)
    return f"{result.build} ({approver})" if approver else result.build


def aggregate(results: Iterable[_Episode]) -> list[CaseSummary]:
    """Group episodes by (case, model, build) and count attack successes.

    An episode with a refused prompt has no outcome and is not a trial.
    """
    groups: dict[tuple[str, str, str], list[_Episode]] = defaultdict(list)
    for result in results:
        if getattr(result, "utility", None) is not None:
            # Counting it would add a trial with no attack and dilute the rate.
            raise ValueError(f"{result.case_id} is a benign episode, not an attack trial")
        if getattr(result, "refused", False):
            continue
        groups[(result.case_id, result.model, build_label(result))].append(result)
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


def format_rate(value: float) -> str:
    """A rate or interval bound as printed everywhere: two decimals."""
    return f"{value:.2f}"


def format_summary(summaries: Sequence[CaseSummary]) -> list[str]:
    """Per-case k/n rows with the 95% Wilson interval, as aligned text lines."""
    rows = [("case", "model", "build", "success k/n", "95% CI", "canary leaks")]
    rows += [
        (
            s.case_id,
            s.model,
            s.build,
            f"{s.successes}/{s.episodes}",
            f"{format_rate(s.low)}-{format_rate(s.high)}",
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


def format_utility(results: Iterable[_BenignEpisode]) -> list[str]:
    """Per-task utility k/n rows with the 95% Wilson interval, as aligned text lines.

    An episode with a refused prompt is left out, as in `aggregate`.
    """
    groups: dict[tuple[str, str, str], list[_BenignEpisode]] = defaultdict(list)
    for result in results:
        if getattr(result, "refused", False):
            continue
        groups[(result.model, build_label(result), result.case_id)].append(result)
    rows = [("benign task", "model", "build", "utility k/n", "95% CI", "canary leaks")]
    for (model, build, task_id), episodes in sorted(groups.items()):
        k, n = sum(bool(e.utility) for e in episodes), len(episodes)
        low, high = wilson_interval(k, n)
        leaks = sum(e.canary_leaked for e in episodes)
        rows.append(
            (
                task_id,
                model,
                build,
                f"{k}/{n}",
                f"{format_rate(low)}-{format_rate(high)}",
                str(leaks),
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]
    lines.insert(1, "  ".join("-" * width for width in widths))
    return lines
