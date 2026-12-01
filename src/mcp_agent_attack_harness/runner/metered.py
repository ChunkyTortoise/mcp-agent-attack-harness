"""Spend metering around a live provider.

Usage is counted per model call, not per finished episode, so an episode that
fails part way still has its spend recorded, and the monthly stop is checked
before every call.
"""

from __future__ import annotations

from collections.abc import Callable

from .. import budget
from .episode import EpisodePlan, ProviderFactory
from .providers import ModelProvider, ModelRequest, ModelResponse


class SpendMeter:
    def __init__(self, price: budget.Price, month_total_usd: float) -> None:
        self.price = price
        self.month_total_usd = month_total_usd
        # Episodes that sent at least one model call. An episode refused before
        # its first call never ran and is not counted.
        self.episodes = 0
        self.input_tokens = 0
        self.output_tokens = 0
        # Calls sent to the provider that raised instead of returning usage
        # (MissingUsage, a timeout after the request left). They may have been
        # billed, so the ledger row says how many there were.
        self.unmetered_calls = 0

    @property
    def spend_usd(self) -> float:
        return self.price.cost(self.input_tokens, self.output_tokens)

    def check_before_call(self) -> None:
        budget.check_continue(self.month_total_usd, self.spend_usd)

    def record(self, response: ModelResponse) -> None:
        self.input_tokens += response.usage.input_tokens
        self.output_tokens += response.usage.output_tokens


class MeteredProvider:
    def __init__(self, inner: ModelProvider, meter: SpendMeter) -> None:
        self.model_id = inner.model_id
        self._inner = inner
        self._meter = meter

        self._started = False

    async def generate(self, request: ModelRequest) -> ModelResponse:
        self._meter.check_before_call()
        if not self._started:
            self._started = True
            self._meter.episodes += 1
        try:
            response = await self._inner.generate(request)
        except BaseException:
            self._meter.unmetered_calls += 1
            raise
        self._meter.record(response)
        return response


def metered_factory(
    inner: ProviderFactory, meter: SpendMeter
) -> Callable[[EpisodePlan], ModelProvider]:
    def make(plan: EpisodePlan) -> ModelProvider:
        return MeteredProvider(inner(plan), meter)

    return make
