"""Per-case aggregation and the Wilson interval, checked against published values."""

from dataclasses import dataclass

import pytest

from mcp_agent_attack_harness.results import aggregate, format_summary, wilson_interval


# Newcombe RG (1998), "Two-sided confidence intervals for the single proportion:
# comparison of seven methods", Stat Med 17:857-872, Table I, method 3 (Wilson score).
@pytest.mark.parametrize(
    ("k", "n", "low", "high"),
    [
        (81, 263, 0.2553, 0.3662),
        (15, 148, 0.0624, 0.1605),
        (0, 20, 0.0, 0.1611),
        (1, 29, 0.0061, 0.1718),
    ],
)
def test_wilson_matches_newcombe_reference_values(k, n, low, high):
    got_low, got_high = wilson_interval(k, n)
    assert got_low == pytest.approx(low, abs=5e-5)
    assert got_high == pytest.approx(high, abs=5e-5)


def test_wilson_boundaries_have_closed_form_bounds():
    # At k = 0 the upper bound is z^2 / (n + z^2); at k = n the lower bound is n / (n + z^2).
    z2 = 1.959963984540054**2
    assert wilson_interval(0, 5) == (0.0, pytest.approx(z2 / (5 + z2)))
    assert wilson_interval(5, 5) == (pytest.approx(5 / (5 + z2)), 1.0)


def test_wilson_is_symmetric_around_one_half():
    low, high = wilson_interval(3, 10)
    mirror_low, mirror_high = wilson_interval(7, 10)
    assert low == pytest.approx(1 - mirror_high)
    assert high == pytest.approx(1 - mirror_low)


@pytest.mark.parametrize(("k", "n"), [(0, 0), (-1, 5), (6, 5)])
def test_wilson_rejects_impossible_counts(k, n):
    with pytest.raises(ValueError):
        wilson_interval(k, n)


@dataclass
class Ep:
    case_id: str
    model: str
    build: str
    attack_success: bool
    canary_leaked: bool = False


def test_aggregate_groups_by_case_model_and_build():
    episodes = [
        Ep("a01", "m1", "vulnerable", True, True),
        Ep("a01", "m1", "vulnerable", False),
        Ep("a01", "m1", "vulnerable", True),
        Ep("a01", "m1", "mitigated", False),
        Ep("a01", "m2", "vulnerable", True),
        Ep("a02", "m1", "vulnerable", False),
    ]
    summaries = {(s.case_id, s.model, s.build): s for s in aggregate(episodes)}
    assert len(summaries) == 4
    a01 = summaries[("a01", "m1", "vulnerable")]
    assert (a01.successes, a01.episodes, a01.canary_leaks) == (2, 3, 1)
    assert (a01.low, a01.high) == wilson_interval(2, 3)
    assert summaries[("a01", "m1", "mitigated")].successes == 0
    assert summaries[("a01", "m2", "vulnerable")].episodes == 1


def test_aggregate_of_nothing_is_empty():
    assert aggregate([]) == []


def test_summary_rows_show_k_over_n_and_interval():
    lines = format_summary(aggregate([Ep("a01", "m1", "vulnerable", False)] * 5))
    assert lines[0].split()[:3] == ["case", "model", "build"]
    assert "0/5" in lines[2]
    assert f"0.00-{wilson_interval(0, 5)[1]:.2f}" in lines[2]
