"""Per-case aggregation and the Wilson interval, checked against published values."""

from dataclasses import dataclass

import pytest

from mcp_agent_attack_harness.results import (
    BOOTSTRAP_SEED,
    aggregate,
    bootstrap_build_difference,
    format_summary,
    wilson_interval,
)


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


def _cases(rates: list[int], repeats: int = 5) -> dict[str, list[bool]]:
    """Case id -> outcomes with `rate` successes out of `repeats` each."""
    return {f"c{i:02d}": [j < k for j in range(repeats)] for i, k in enumerate(rates)}


def test_bootstrap_same_seed_same_output_and_seed_matters():
    vuln = _cases([5, 4, 0, 3, 5, 1, 0, 2, 4, 5, 0, 3])
    hard = _cases([1, 0, 0, 1, 2, 0, 0, 0, 1, 2, 0, 1])
    a = bootstrap_build_difference(vuln, hard, seed=7)
    b = bootstrap_build_difference(vuln, hard, seed=7)
    c = bootstrap_build_difference(vuln, hard, seed=8)
    assert a == b
    assert (a.low, a.high) != (c.low, c.high)
    assert a.estimate == c.estimate
    assert bootstrap_build_difference(vuln, hard).seed == BOOTSTRAP_SEED


def test_bootstrap_known_difference_excludes_zero():
    vuln = _cases([5, 4, 5, 3, 5, 4, 5, 5, 4, 5, 3, 5])
    hard = _cases([0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0])
    d = bootstrap_build_difference(vuln, hard)
    assert d.estimate == pytest.approx(
        sum(
            vuln_k - hard_k
            for vuln_k, hard_k in zip(
                [5, 4, 5, 3, 5, 4, 5, 5, 4, 5, 3, 5],
                [0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0],
                strict=True,
            )
        )
        / 60
    )
    assert 0 < d.low <= d.estimate <= d.high <= 1


def test_bootstrap_no_difference_includes_zero():
    # Same rates on both builds but alternating signs across cases.
    vuln = _cases([5, 0, 4, 1, 3, 2, 5, 0, 4, 1, 3, 2])
    hard = _cases([4, 1, 5, 0, 2, 3, 4, 1, 5, 0, 2, 3])
    d = bootstrap_build_difference(vuln, hard)
    assert d.estimate == pytest.approx(0.0)
    assert d.low < 0 < d.high


def test_bootstrap_resamples_cases_not_episodes():
    # One case differs by 1.0 (5/5 vs 0/5), eleven cases do not differ. Resampling
    # cases gives a statistic that is a multiple of 1/12 (k draws of the one
    # case); resampling the 60 pooled episodes would give multiples of 1/60.
    vuln = _cases([5] + [2] * 11)
    hard = _cases([0] + [2] * 11)
    d = bootstrap_build_difference(vuln, hard, resamples=500)
    assert d.estimate == pytest.approx(1 / 12)
    assert d.low == 0.0  # P(the case is never drawn) = (11/12)^12 = 0.35 > 2.5%
    assert d.high * 12 == pytest.approx(round(d.high * 12))


def test_bootstrap_is_paired_across_builds():
    # Constant per-case gap of 0.2 with large case-to-case variation: pairing
    # makes the difference exact, so the interval collapses onto it.
    vuln = _cases([5, 1, 4, 2, 3, 5, 1, 4, 2, 3, 5, 1])
    hard = _cases([4, 0, 3, 1, 2, 4, 0, 3, 1, 2, 4, 0])
    d = bootstrap_build_difference(vuln, hard)
    assert (d.low, d.high) == (pytest.approx(0.2), pytest.approx(0.2))


def test_bootstrap_rejects_bad_input():
    with pytest.raises(ValueError, match="same case ids"):
        bootstrap_build_difference(_cases([1, 2]), _cases([1]))
    with pytest.raises(ValueError, match="at least one case"):
        bootstrap_build_difference({}, {})
    with pytest.raises(ValueError, match="resamples"):
        bootstrap_build_difference(_cases([1]), _cases([1]), resamples=0)
