from dataclasses import replace
from decimal import Decimal

import pytest

from carelog.reporting.metrics import METRIC_REGISTRY, calculate_metrics
from tests.reporting.test_reporting_acceptance import valid_result


NAMES = (
    "completed_visit_count", "planned_visit_count", "cancelled_visit_count",
    "unique_client_count", "completed_minutes", "planned_minutes", "distance_km",
    "service_value", "company_expenses", "customer_expenses", "total_expenses",
    "expense_count", "average_visit_minutes", "average_visit_value",
    "value_per_visit_hour", "distance_per_visit", "visit_completion_rate",
    "visit_cancellation_rate",
)


def calculate(result, unique=0, company=Decimal("0"), customer=Decimal("0"),
              classified=0, value_duration=0):
    return calculate_metrics(result, unique, company, customer, classified, value_duration)


def test_registry_has_all_unique_names_and_required_metadata():
    assert len(METRIC_REGISTRY) == 18
    assert set(METRIC_REGISTRY) == set(NAMES)
    identifiers = []
    for key, definition in METRIC_REGISTRY.items():
        assert definition.identifier == key
        identifiers.append(definition.identifier)
        for attribute in ("unit", "data_type", "basis", "calculation_version",
                          "missing_data", "aggregation", "comparable",
                          "privacy_classification"):
            assert getattr(definition, attribute)
    assert len(set(identifiers)) == len(identifiers)


def test_coverage_and_no_data_do_not_turn_missing_values_into_zero():
    empty = calculate(valid_result())
    assert set(empty) == set(NAMES)
    assert empty["average_visit_minutes"].quality_status == "no_data"
    assert empty["average_visit_minutes"].value is None
    missing = replace(valid_result(), completed_visit_count=2,
                      completed_visits_without_duration=2,
                      completed_visits_without_distance=2,
                      completed_visits_without_value=2)
    metrics = calculate(missing, unique=1)
    for name in ("average_visit_minutes", "average_visit_value", "value_per_visit_hour",
                 "distance_per_visit"):
        metric = metrics[name]
        assert metric.quality_status == "unavailable"
        assert metric.value is None
        assert metric.total_record_count == 2
        assert metric.valid_record_count == 0
        assert metric.missing_record_count == 2
        assert metric.coverage_percent == Decimal("0")


def test_genuine_zero_and_partial_data():
    result = replace(valid_result(), completed_visit_count=2,
                     completed_visits_without_duration=1,
                     completed_visits_without_distance=1,
                     completed_visits_without_value=1,
                     completed_minutes=30)
    metrics = calculate(result, unique=1, value_duration=30)
    assert metrics["distance_per_visit"].value == Decimal("0")
    assert metrics["distance_per_visit"].quality_status == "partial"
    assert metrics["distance_per_visit"].coverage_percent == Decimal("50")
    assert metrics["average_visit_value"].value == Decimal("0")
    assert metrics["average_visit_value"].quality_status == "partial"
    assert metrics["value_per_visit_hour"].value == Decimal("0")


def test_open_planned_visits_do_not_count_as_failed():
    result = replace(valid_result(), completed_visit_count=3, cancelled_visit_count=1,
                     planned_visit_count=100, planned_visits_without_duration=100,
                     completed_visits_without_duration=3,
                     completed_visits_without_distance=3, completed_visits_without_value=3)
    metrics = calculate(result, unique=2)
    assert metrics["visit_completion_rate"].value == Decimal("75")
    assert metrics["visit_cancellation_rate"].value == Decimal("25")
    result = replace(valid_result(), planned_visit_count=1, planned_visits_without_duration=1)
    metrics = calculate(result)
    assert metrics["visit_completion_rate"].value is None
    assert metrics["visit_cancellation_rate"].value is None


@pytest.mark.parametrize("changes,arguments", [
    ({"completed_visit_count": 1, "completed_visits_without_duration": 2}, {}),
    ({"completed_visit_count": 1, "completed_visits_without_value": 2}, {}),
    ({"completed_visit_count": 1, "completed_visits_without_distance": 2}, {}),
    ({"planned_visit_count": 1, "planned_visits_without_duration": 2}, {}),
    ({"completed_visit_count": 1}, {"unique": 2}),
    ({"expense_count": 1}, {"classified": 2}),
    ({"expense_count": 1, "total_amount": Decimal("1")},
     {"company": Decimal("2"), "classified": 1}),
    ({}, {"company": Decimal("NaN")}),
    ({}, {"customer": Decimal("Infinity")}),
    ({}, {"value_duration": -1}),
    ({"completed_visit_count": 1, "completed_visits_without_value": 1,
      "service_value": Decimal("1")}, {"unique": 1}),
    ({"completed_visit_count": 1, "completed_visits_without_distance": 1,
      "distance_km": Decimal("1")}, {"unique": 1}),
    ({"completed_visit_count": 1, "completed_visits_without_duration": 1,
      "completed_minutes": 1}, {"unique": 1}),
    ({"planned_visit_count": 1, "planned_visits_without_duration": 1,
      "planned_minutes": 1}, {}),
    ({"completed_visit_count": 1, "completed_visits_without_value": 1}, {}),
    ({"completed_visit_count": 1, "completed_minutes": 1}, {"unique": 1}),
])
def test_reject_inconsistent_or_invalid_inputs(changes, arguments):
    with pytest.raises(ValueError):
        calculate(replace(valid_result(), **changes), **arguments)


def test_unknown_expense_category_is_not_classified():
    result = replace(valid_result(), expense_count=2, total_amount=Decimal("8"))
    metrics = calculate(result, company=Decimal("3"), classified=1)
    assert metrics["total_expenses"].value == Decimal("8")
    assert metrics["company_expenses"].value == Decimal("3")
    assert metrics["company_expenses"].quality_status == "partial"
    assert metrics["customer_expenses"].quality_status == "partial"


@pytest.mark.parametrize("name,value", [
    ("completed_visit_count", 2),
    ("distance_km", 1),
])
def test_engine_rejects_invalid_source_metrics(name, value):
    from unittest.mock import Mock

    from carelog.reporting.engine import ReportEngine
    from carelog.reporting.models import ReportRequest

    base = replace(valid_result(), completed_visit_count=1, completed_minutes=60,
                   distance_km=Decimal("1"), service_value=Decimal("30"))
    metrics = calculate(base, unique=1, value_duration=60)
    result = replace(base, metrics=metrics)
    result.metrics[name] = replace(result.metrics[name], value=value)
    source = Mock()
    source.load.return_value = result
    with pytest.raises(ValueError):
        ReportEngine(source).generate(ReportRequest(1, result.period))


def test_hourly_value_preserves_original_matched_duration_and_value():
    result = replace(valid_result(), completed_visit_count=2, completed_minutes=120,
                     completed_visits_without_value=1, service_value=Decimal("15.00"))
    metrics = calculate(result, unique=1, value_duration=30)
    hourly = metrics["value_per_visit_hour"]
    assert hourly.value == Decimal("30")
    assert hourly.numerator == Decimal("15.00")
    assert hourly.denominator == 30
    assert hourly.quality_status == "partial"
    assert metrics["average_visit_value"].denominator == 1


def test_empty_and_unavailable_ratios_keep_distinct_quality_states():
    empty = calculate(valid_result())["value_per_visit_hour"]
    assert empty.quality_status == "no_data"
    assert empty.value is None
    assert empty.numerator == Decimal("0")
    assert empty.denominator == 0
    missing_result = replace(valid_result(), completed_visit_count=1,
                             completed_visits_without_duration=1,
                             completed_visits_without_distance=1,
                             completed_visits_without_value=1)
    unavailable = calculate(missing_result, unique=1)["value_per_visit_hour"]
    assert unavailable.quality_status == "unavailable"
    assert unavailable.value is None
    assert unavailable.missing_record_count == 1


@pytest.mark.parametrize("component", [Decimal("NaN"), Decimal("Infinity"),
                                        Decimal("-1"), -1, True, "1"])
@pytest.mark.parametrize("field", ["numerator", "denominator"])
def test_metric_components_reject_invalid_values(field, component):
    metric = calculate(valid_result())["value_per_visit_hour"]
    with pytest.raises(ValueError):
        replace(metric, **{field: component})
