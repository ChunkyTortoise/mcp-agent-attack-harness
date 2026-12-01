"""Budget guard: estimate before a run, refuse above the caps, log spend.

Rewritten from a shell cost guard used in earlier lab work. Limits come from
the project plan: ask for confirmation above USD 20 per run, never pass USD 24
in a calendar month.
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

CONFIRM_ABOVE_USD = 20.0
MONTHLY_STOP_USD = 24.0

# Planning assumption for one episode, used only for the estimate. Actual
# spend is computed from the usage fields the API returns.
EST_INPUT_TOKENS_PER_EPISODE = 6000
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
        )
        for name, row in models.items()
    }


def price_for(model: str, prices: dict[str, Price] | None = None) -> Price:
    prices = load_prices() if prices is None else prices
    if model not in prices:
        raise BudgetRefused(
            f"no price on file for {model!r}. Add it to pricing.toml with a source and date "
            f"before a live run. Priced models: {sorted(prices)}"
        )
    return prices[model]


def estimate_cost(price: Price, episodes: int) -> float:
    return episodes * price.cost(EST_INPUT_TOKENS_PER_EPISODE, EST_OUTPUT_TOKENS_PER_EPISODE)


class Ledger:
    """Append-only JSONL spend log. Each line carries the month total after it."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def month_total(self, month: str) -> float:
        return sum(e["cost_usd"] for e in self.entries() if e["month"] == month)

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
            "cost_usd": round(cost_usd, 6),
            # Calls that raised before usage was known. cost_usd excludes them,
            # so a nonzero value means the true spend may be higher.
            "unmetered_calls": unmetered_calls,
            "month_total_usd": round(self.month_total(month) + cost_usd, 6),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


def current_month(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).strftime("%Y-%m")


def check_start(estimate_usd: float, month_total_usd: float, *, confirmed: bool) -> None:
    """Raise BudgetRefused if a run with this estimate may not start."""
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


def check_continue(month_total_usd: float, run_spend_usd: float) -> None:
    """Raise BudgetRefused once actual spend reaches the monthly stop."""
    if month_total_usd + run_spend_usd >= MONTHLY_STOP_USD:
        raise BudgetRefused(
            f"spend reached USD {month_total_usd + run_spend_usd:.2f} this month; "
            f"stopping at the USD {MONTHLY_STOP_USD:.2f} limit."
        )
