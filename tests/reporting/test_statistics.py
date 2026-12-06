from decimal import Decimal

import pytest

from carelog.reporting.statistics import (
    arithmetic_mean,
    linear_forecast,
    linear_trend,
    maximum,
    median,
    median_absolute_deviation,
    minimum,
    moving_average,
    population_standard_deviation,
    weighted_mean,
)


def test_descriptive_statistics_have_independent_expected_values():
    values = (Decimal("1"), Decimal("2"), Decimal("2"), Decimal("7"))
    assert arithmetic_mean(values) == Decimal("3")
    assert median(values) == Decimal("2")
    assert minimum(values) == Decimal("1")
    assert maximum(values) == Decimal("7")
    assert median_absolute_deviation(values) == Decimal("0.5")
    population = (Decimal("2"), Decimal("4"), Decimal("4"), Decimal("4"),
                  Decimal("5"), Decimal("5"), Decimal("7"), Decimal("9"))
    assert population_standard_deviation(population) == Decimal("2")


def test_weighted_mean_uses_original_weights():
    values = (Decimal("10"), Decimal("40"))
    weights = (Decimal("9"), Decimal("1"))
    assert weighted_mean(values, weights) == Decimal("13")


def test_moving_average_returns_each_complete_window():
    values = (Decimal("1"), Decimal("3"), Decimal("5"), Decimal("7"))
    assert moving_average(values, 3) == (Decimal("3"), Decimal("5"))


@pytest.mark.parametrize("values, expected", [
    (("1", "3", "5"), ("2", "1")),
    (("5", "3", "1"), ("-2", "5")),
    (("4", "4", "4"), ("0", "4")),
])
def test_linear_trend_slope_and_intercept(values, expected):
    samples = ()
    for value in values:
        samples += (Decimal(value),)
    slope, intercept = linear_trend(samples)
    assert slope == Decimal(expected[0])
    assert intercept == Decimal(expected[1])


def test_linear_forecast_projects_after_last_observation():
    values = (Decimal("1"), Decimal("3"), Decimal("5"), Decimal("7"),
              Decimal("9"), Decimal("11"))
    assert linear_forecast(values, 2) == (Decimal("13"), Decimal("15"))


def test_fractional_precision_is_preserved():
    values = (Decimal("0.1"), Decimal("0.2"), Decimal("0.3"))
    assert arithmetic_mean(values) == Decimal("0.2")
    assert linear_trend(values) == (Decimal("0.1"), Decimal("0.1"))


@pytest.mark.parametrize("function", [
    arithmetic_mean, median, minimum, maximum, population_standard_deviation,
    median_absolute_deviation, linear_trend,
])
@pytest.mark.parametrize("values", [
    (),
    (Decimal("NaN"),),
    (Decimal("Infinity"),),
    (Decimal("-Infinity"),),
    (Decimal("1"), None),
])
def test_invalid_samples_are_rejected(function, values):
    with pytest.raises(ValueError):
        function(values)


@pytest.mark.parametrize("values, weights", [
    ((), ()),
    ((Decimal("1"),), ()),
    ((Decimal("1"),), (Decimal("0"),)),
    ((Decimal("1"),), (Decimal("-1"),)),
    ((Decimal("1"),), (Decimal("NaN"),)),
    ((Decimal("Infinity"),), (Decimal("1"),)),
])
def test_invalid_weighted_samples_are_rejected(values, weights):
    with pytest.raises(ValueError):
        weighted_mean(values, weights)


@pytest.mark.parametrize("window", [0, -1, 3, True])
def test_invalid_moving_average_window_is_rejected(window):
    with pytest.raises(ValueError):
        moving_average((Decimal("1"), Decimal("2")), window)


def test_forecast_requires_six_observations():
    values = (Decimal("1"), Decimal("2"), Decimal("3"), Decimal("4"), Decimal("5"))
    with pytest.raises(ValueError):
        linear_forecast(values, 1)


@pytest.mark.parametrize("steps", [0, -1, True])
def test_forecast_rejects_invalid_horizon(steps):
    values = (Decimal("1"), Decimal("2"), Decimal("3"), Decimal("4"),
              Decimal("5"), Decimal("6"))
    with pytest.raises(ValueError):
        linear_forecast(values, steps)


def test_median_even_and_single_observation():
    assert median((Decimal("1"), Decimal("4"))) == Decimal("2.5")
    assert median((Decimal("-7"),)) == Decimal("-7")
    assert population_standard_deviation((Decimal("8"),)) == Decimal("0")


def test_zero_weights_are_ignored_and_fractional_weights_preserve_precision():
    values = (Decimal("1.1"), Decimal("1.2"), Decimal("100"))
    weights = (Decimal("0.1"), Decimal("0.3"), Decimal("0"))
    assert weighted_mean(values, weights) == Decimal("1.175")


@pytest.mark.parametrize("function", [
    arithmetic_mean, median, minimum, maximum, population_standard_deviation,
    median_absolute_deviation, linear_trend,
])
def test_observation_limit_is_enforced(function):
    samples = (Decimal("1"),) * 367
    with pytest.raises(ValueError):
        function(samples)


def test_moving_average_supports_single_and_complete_windows():
    values = (Decimal("1"), Decimal("2"), Decimal("6"))
    assert moving_average(values, 1) == values
    assert moving_average(values, 3) == (Decimal("3"),)


def test_linear_trend_requires_three_observations():
    with pytest.raises(ValueError):
        linear_trend((Decimal("1"), Decimal("2")))


def test_forecast_rejects_excessive_horizon():
    values = (Decimal("1"),) * 6
    with pytest.raises(ValueError):
        linear_forecast(values, 367)


def test_weighted_mean_rejects_mismatched_nonempty_lengths():
    with pytest.raises(ValueError):
        weighted_mean((Decimal("1"), Decimal("2")), (Decimal("1"),))
