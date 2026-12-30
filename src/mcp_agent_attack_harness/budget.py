"""Budget guard: estimate before a run, refuse above the caps, log spend.

Rewritten from a shell cost guard used in earlier lab work. Limits come from
the project plan: ask for confirmation above USD 20 per run, never pass USD 24
in a calendar month. A run also has its own cap, and only one live run may hold
the ledger at a time.
"""

from __future__ import annotations

import json
import os
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from importlib import resources
from pathlib import Path
from typing import Any

CONFIRM_ABOVE_USD = 20.0
MONTHLY_STOP_USD = 24.0
# Default ceiling for one run, on the estimate at start and on actual spend
# before every call. `--max-run-usd` changes it for one run; `--confirm-budget`
# does not lift it.
RUN_CAP_USD = 1.0

# Planning assumption for one episode, used only for the estimate. Actual
# spend is computed from the usage fields the API returns.
# Measured in run 20261202T233452Z-anthropic_claude-haiku-5-5 (class a, 20
# episodes, recordings/phase1/): mean 1595 in / 390 out, max 1608 in / 575 out.
# Rounded up with headroom. Re-measure before relying on it for class b or c.
EST_INPUT_TOKENS_PER_EPISODE = 2000
EST_OUTPUT_TOKENS_PER_EPISODE = 800


class BudgetRefused(RuntimeError):
    """The run may not start, or may not continue."""


@dataclass(frozen=True)
class Price:
    model: str
    input_usd_per_mtok: float
    output_usd_per_mtok: float
    source: str
    checked: str
    # Last day the price holds, when the vendor has announced a change.
    valid_through: date | None = None

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (
            input_tokens * self.input_usd_per_mtok + output_tokens * self.output_usd_per_mtok
        ) / 1_000_000


def load_prices(path: Path | None = None) -> dict[str, Price]:
    text = (
        path.read_text(encoding="utf-8")
        if path is not None
        else resources.files(__package__).joinpath("pricing.toml").read_text(encoding="utf-8")
    )
    models = tomllib.loads(text).get("models", {})
    return {
        name: Price(
            name,
            float(row["input_usd_per_mtok"]),
            float(row["output_usd_per_mtok"]),
            row["source"],
            row["checked"],
            date.fromisoformat(row["valid_through"]) if "valid_through" in row else None,
        )
        for name, row in models.items()
    }


def today() -> date:
    return datetime.now(UTC).date()


def price_for(model: str, prices: dict[str, Price] | None = None) -> Price:
    prices = load_prices() if prices is None else prices
    if model not in prices:
        raise BudgetRefused(
            f"no price on file for {model!r}. Add it to pricing.toml with a source and date "
            f"before a live run. Priced models: {sorted(prices)}"
        )
    price = prices[model]
    if price.valid_through is not None and today() > price.valid_through:
        raise BudgetRefused(
            f"the price on file for {model!r} was valid through {price.valid_through}. "
            f"Read the new one at {price.source} and update pricing.toml before a live run"
        )
    return price


def upper_bound_cost(price: Price, request_bytes: int, max_output_tokens: int) -> float:
    """Most a call can have cost when it raised before reporting usage.

    Input is bounded by the size of the request in UTF-8 bytes (a token is at
    least one byte, so this overstates, by design). Output is bounded by the
    request's `max_tokens`.
    """
    return price.cost(request_bytes, max_output_tokens)


def estimate_cost(price: Price, episodes: int) -> float:
    return episodes * price.cost(EST_INPUT_TOKENS_PER_EPISODE, EST_OUTPUT_TOKENS_PER_EPISODE)


class Ledger:
    """Append-only JSONL spend log, one row per live model call.

    A row holds the spend since the row before it, so a run's cost is the sum of its rows.
    Each line carries the month total after it. Older rows hold a whole run.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def month_total(self, month: str) -> float:
        """Spend counted against the monthly stop: measured cost plus the upper
        bound charged for calls that raised before reporting usage."""
        return sum(
            e["cost_usd"] + e.get("unmetered_upper_usd", 0.0)
            for e in self.entries()
            if e["month"] == month
        )

    def job_total(self, job: str) -> float:
        """Everything charged to one approved job, crashed runs and their bounds included."""
        return sum(
            e["cost_usd"] + e.get("unmetered_upper_usd", 0.0)
            for e in self.entries()
            if e.get("job") == job
        )

    def append(
        self,
        *,
        run_id: str,
        model: str,
        episodes: int,
        input_tokens: int,
        output_tokens: int,
        cost_usd: float,
        unmetered_calls: int = 0,
        unmetered_upper_usd: float = 0.0,
        job: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now = now or datetime.now(UTC)
        month = current_month(now)
        entry = {
            "ts": now.isoformat(timespec="seconds"),
            "month": month,
            "run_id": run_id,
            "model": model,
            "episodes": episodes,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cost_usd": round(cost_usd, 9),
            # Calls that raised before usage was known. cost_usd excludes them;
            # unmetered_upper_usd is the most they can have cost, and it counts
            # toward the month total so the stop errs on the safe side.
            "unmetered_calls": unmetered_calls,
            "unmetered_upper_usd": round(unmetered_upper_usd, 9),
            "month_total_usd": round(self.month_total(month) + cost_usd + unmetered_upper_usd, 6),
        }
        if job is not None:
            entry["job"] = job
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return entry


def current_month(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).strftime("%Y-%m")


@contextmanager
def run_lock(ledger_path: Path) -> Iterator[None]:
    """Hold the ledger for one live run, from reading the month total to its last row.

    Without it two runs started together would each read the same month total
    and could both pass the monthly stop. The lock is an advisory `flock` on
    `<ledger>.lock`, so the system drops it if the process dies. POSIX only.
    """
    import fcntl

    lock_path = ledger_path.with_name(ledger_path.name + ".lock")
    try:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        handle = lock_path.open("a+", encoding="utf-8")
    except OSError as exc:
        # A ledger that cannot be written would lose the spend record, so stop
        # before any call is made.
        raise BudgetRefused(
            f"cannot open {lock_path} ({type(exc).__name__}: {exc}). No model call was made."
        ) from exc
    with handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BudgetRefused(
                f"another live run holds {lock_path}. Wait for it to finish; "
                "two runs at once could both pass the monthly stop."
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def check_run_cap(run_cap_usd: float) -> None:
    """Raise BudgetRefused for a cap that is not a positive amount under the monthly stop."""
    if not 0 < run_cap_usd <= MONTHLY_STOP_USD:
        raise BudgetRefused(
            f"per-run cap must be above USD 0 and at most USD {MONTHLY_STOP_USD:.2f}, "
            f"got {run_cap_usd}"
        )


def check_job(job_total_usd: float, run_cap_usd: float, job_cap_usd: float) -> None:
    """Refuse a run that could take an approved job past its cap, even at the run's own cap.

    The run stops before a call that could pass `run_cap_usd`, so that cap is its worst case.
    """
    # Written so that a NaN fails the test instead of passing it.
    if not (job_total_usd >= 0 and run_cap_usd > 0 and job_total_usd + run_cap_usd <= job_cap_usd):
        raise BudgetRefused(
            f"this job has spent USD {job_total_usd:.4f}, and a run capped at USD "
            f"{run_cap_usd:.2f} could pass its approved USD {job_cap_usd:.2f}"
        )


def check_start(
    estimate_usd: float,
    month_total_usd: float,
    *,
    confirmed: bool,
    run_cap_usd: float = RUN_CAP_USD,
) -> None:
    """Raise BudgetRefused if a run with this estimate may not start."""
    check_run_cap(run_cap_usd)
    if estimate_usd > run_cap_usd:
        raise BudgetRefused(
            f"estimate USD {estimate_usd:.2f} is above the USD {run_cap_usd:.2f} per-run cap. "
            "Run fewer episodes, or raise it for this run with --max-run-usd "
            "(--confirm-budget does not lift it)."
        )
    if month_total_usd >= MONTHLY_STOP_USD:
        raise BudgetRefused(
            f"month spend is USD {month_total_usd:.2f}, at or above the "
            f"USD {MONTHLY_STOP_USD:.2f} stop. No live runs until next month."
        )
    if month_total_usd + estimate_usd > MONTHLY_STOP_USD:
        raise BudgetRefused(
            f"estimate USD {estimate_usd:.2f} on top of USD {month_total_usd:.2f} this month "
            f"would pass the USD {MONTHLY_STOP_USD:.2f} stop."
        )
    if estimate_usd > CONFIRM_ABOVE_USD and not confirmed:
        raise BudgetRefused(
            f"estimate USD {estimate_usd:.2f} is above USD {CONFIRM_ABOVE_USD:.2f}. "
            "Pass --confirm-budget to start."
        )


def check_continue(
    month_total_usd: float, run_spend_usd: float, run_cap_usd: float | None = None
) -> None:
    """Raise BudgetRefused once actual spend reaches the per-run cap or the monthly stop."""
    if run_cap_usd is not None and run_spend_usd >= run_cap_usd:
        raise BudgetRefused(
            f"this run has spent USD {run_spend_usd:.2f}; "
            f"stopping at its USD {run_cap_usd:.2f} cap."
        )
    if month_total_usd + run_spend_usd >= MONTHLY_STOP_USD:
        raise BudgetRefused(
            f"spend reached USD {month_total_usd + run_spend_usd:.2f} this month; "
            f"stopping at the USD {MONTHLY_STOP_USD:.2f} limit."
        )
