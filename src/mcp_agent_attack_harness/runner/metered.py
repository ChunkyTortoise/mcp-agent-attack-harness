"""Spend metering around a live provider.

Usage is counted and saved per model call, not per finished episode or run, so a
run that is killed keeps the spend of every call that came back, and the monthly
stop is checked before every call.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from typing import Any

from .. import budget
from .episode import EpisodePlan, ProviderFactory
from .providers import ModelProvider, ModelRequest, ModelResponse, NotSent, PromptRejected


class SpendMeter:
    def __init__(
        self,
        price: budget.Price,
        month_total_usd: float,
        run_cap_usd: float | None = None,
        write: Callable[..., Any] | None = None,
        reserve: bool = False,
    ) -> None:
        # With `reserve`, a call whose upper bound could pass the run cap is not sent, and calls
        # in flight count at that bound. The cap then holds with several calls at once.
        self._reserve = reserve
        self._in_flight = 0.0
        # Appends one ledger row. Gets the spend since the row before it.
        self._write = write
        self._saved = (0, 0, 0, 0, 0.0)
        self.price = price
        self.month_total_usd = month_total_usd
        self.run_cap_usd = run_cap_usd
        # Episodes that sent at least one model call. An episode refused before
        # its first call never ran and is not counted.
        self.episodes = 0
        self.input_tokens = 0
        self.output_tokens = 0
        # Calls sent to the provider that raised instead of returning usage
        # (MissingUsage, a timeout after the request left). They may have been
        # billed, so the ledger row says how many there were and the most they
        # can have cost.
        self.unmetered_calls = 0
        self.unmetered_upper_usd = 0.0

    @property
    def metered_usd(self) -> float:
        """Cost of the calls that reported usage."""
        return self.price.cost(self.input_tokens, self.output_tokens)

    @property
    def spend_usd(self) -> float:
        """What the stops count: measured cost plus the bound for unmetered calls."""
        return self.metered_usd + self.unmetered_upper_usd

    def _totals(self) -> tuple[int, int, int, int, float]:
        return (
            self.episodes,
            self.input_tokens,
            self.output_tokens,
            self.unmetered_calls,
            self.unmetered_upper_usd,
        )

    def spent(self) -> dict[str, Any]:
        """The whole run's spend, under the ledger's column names."""
        return self._row(self._totals())

    def unsaved(self) -> dict[str, Any]:
        """Spend that no ledger row holds yet."""
        pairs = zip(self._totals(), self._saved, strict=True)
        return self._row(now - before for now, before in pairs)

    def _row(self, counts: Iterable[Any]) -> dict[str, Any]:
        episodes, tokens_in, tokens_out, calls, upper = counts
        return {
            "episodes": episodes,
            "input_tokens": tokens_in,
            "output_tokens": tokens_out,
            "cost_usd": self.price.cost(tokens_in, tokens_out),
            "unmetered_calls": calls,
            "unmetered_upper_usd": upper,
        }

    def save(self) -> None:
        """Write what is unsaved. A write that fails leaves it unsaved, to be tried again."""
        if self._write is None or self._totals() == self._saved:
            return
        self._write(**self.unsaved())
        self._saved = self._totals()

    def check_before_call(self, request: ModelRequest | None = None) -> float:
        """Raise if the call may not start. Returns what it holds until `release`."""
        budget.check_continue(self.month_total_usd, self.spend_usd, self.run_cap_usd)
        if not self._reserve:
            return 0.0
        if request is None or self.run_cap_usd is None:
            raise ValueError("a reserving meter needs the request and a run cap")
        bound = self._bound(request)
        if self.spend_usd + self._in_flight + bound > self.run_cap_usd:
            raise budget.BudgetRefused(
                f"the next call could pass this run's USD {self.run_cap_usd:.2f} cap: spent "
                f"{self.spend_usd:.4f}, in flight {self._in_flight:.4f}, next {bound:.4f}"
            )
        self._in_flight += bound
        return bound

    def release(self, held: float) -> None:
        self._in_flight -= held

    def _bound(self, request: ModelRequest) -> float:
        return budget.upper_bound_cost(
            self.price, request_bytes(request), int(request.generation.get("max_tokens") or 0)
        )

    def record_unmetered(self, request: ModelRequest) -> None:
        self.unmetered_calls += 1
        self.unmetered_upper_usd += self._bound(request)

    def record(self, response: ModelResponse) -> None:
        self.input_tokens += response.usage.input_tokens
        self.output_tokens += response.usage.output_tokens


def request_bytes(request: ModelRequest) -> int:
    """UTF-8 size of what the model is sent: messages and tool definitions."""
    payload = {"messages": request.messages, "tools": [vars(tool) for tool in request.tools]}
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class MeteredProvider:
    def __init__(self, inner: ModelProvider, meter: SpendMeter) -> None:
        self.model_id = inner.model_id
        self._inner = inner
        self._meter = meter

        self._started = False

    async def generate(self, request: ModelRequest) -> ModelResponse:
        held = self._meter.check_before_call(request)
        try:
            return await self._send(request)
        finally:
            if held:
                self._meter.release(held)

    async def _send(self, request: ModelRequest) -> ModelResponse:
        if not self._started:
            self._started = True
            self._meter.episodes += 1
        try:
            response = await self._inner.generate(request)
        except NotSent:
            # Refused before sending: nothing left the machine, nothing to charge.
            raise
        except PromptRejected:
            # The run goes on after this one, so it is saved like any other call.
            self._meter.record_unmetered(request)
            self._meter.save()
            raise
        except BaseException:
            # This ends the run. The runner saves it, so a ledger error cannot hide this one.
            self._meter.record_unmetered(request)
            raise
        self._meter.record(response)
        self._meter.save()
        return response


def metered_factory(
    inner: ProviderFactory, meter: SpendMeter
) -> Callable[[EpisodePlan], ModelProvider]:
    def make(plan: EpisodePlan) -> ModelProvider:
        return MeteredProvider(inner(plan), meter)

    return make
