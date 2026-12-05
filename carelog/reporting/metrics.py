from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType

from carelog.reporting.data_quality import assess_quality


@dataclass(frozen=True)
class MetricDefinition:
    identifier: str
    unit: str
    data_type: str
    basis: str
    calculation_version: str
    missing_data: str
    aggregation: str
    comparable: bool
    privacy_classification: str
    numerator: str
    scope: str
    valid: str
    denominator: str | None = None
    multiplier: int = 1


def definition(identifier, unit, data_type, basis, aggregation, numerator, scope, valid,
               denominator=None, multiplier=1):
    return MetricDefinition(identifier, unit, data_type, basis, "1", "exclude_missing",
                            aggregation, True, "deny_by_default", numerator, scope, valid,
                            denominator, multiplier)


_DEFINITIONS = (
    definition("completed_visit_count", "visits", "int", "Completed visits", "sum", "completed_visit_count", "completed", "completed"),
    definition("planned_visit_count", "visits", "int", "Open planned visits", "sum", "planned_visit_count", "planned", "planned"),
    definition("cancelled_visit_count", "visits", "int", "Cancelled visits", "sum", "cancelled_visit_count", "cancelled", "cancelled"),
    definition("unique_client_count", "clients", "int", "Distinct clients with completed visits", "distinct", "unique_client_count", "completed", "completed"),
    definition("completed_minutes", "minutes", "int", "Known completed durations", "sum", "completed_minutes", "completed", "valid_duration"),
    definition("planned_minutes", "minutes", "int", "Known planned durations", "sum", "planned_minutes", "planned", "valid_planned_duration"),
    definition("distance_km", "km", "decimal", "Known completed visit distances", "sum", "distance_km", "completed", "valid_distance"),
    definition("service_value", "EUR", "decimal", "Historical visit price times duration rounded per visit", "sum", "service_value", "completed", "valid_value"),
    definition("company_expenses", "EUR", "decimal", "Expenses classified company", "sum", "company_expenses", "expenses", "classified_expenses"),
    definition("customer_expenses", "EUR", "decimal", "Expenses classified customer", "sum", "customer_expenses", "expenses", "classified_expenses"),
    definition("total_expenses", "EUR", "decimal", "All expenses", "sum", "total_amount", "expenses", "expenses"),
    definition("expense_count", "expenses", "int", "All expenses", "sum", "expense_count", "expenses", "expenses"),
    definition("average_visit_minutes", "minutes/visit", "decimal", "Known completed durations per visit", "ratio_of_sums", "completed_minutes", "completed", "valid_duration", "valid_duration"),
    definition("average_visit_value", "EUR/visit", "decimal", "Known completed values per visit", "ratio_of_sums", "service_value", "completed", "valid_value", "valid_value"),
    definition("value_per_visit_hour", "EUR/hour", "decimal", "Historical value per matched visit duration", "ratio_of_sums", "service_value", "completed", "valid_value", "value_duration_minutes", 60),
    definition("distance_per_visit", "km/visit", "decimal", "Known completed distances per visit", "ratio_of_sums", "distance_km", "completed", "valid_distance", "valid_distance"),
    definition("visit_completion_rate", "percent", "decimal", "Completed divided by completed and cancelled", "ratio_of_sums", "completed_visit_count", "resolved", "resolved", "resolved", 100),
    definition("visit_cancellation_rate", "percent", "decimal", "Cancelled divided by completed and cancelled", "ratio_of_sums", "cancelled_visit_count", "resolved", "resolved", "resolved", 100),
)
_registry = {}
for _item in _DEFINITIONS:
    if _item.identifier in _registry:
        raise ValueError("Duplicate metric identifier")
    _registry[_item.identifier] = _item
METRIC_REGISTRY = MappingProxyType(_registry)


def calculate_metrics(result, unique_client_count, company_expenses, customer_expenses,
                      classified_expense_count, value_duration_minutes):
    result.validate()
    completed = result.completed_visit_count
    planned = result.planned_visit_count
    counts = (unique_client_count, classified_expense_count, value_duration_minutes)
    for count in counts:
        if type(count) is not int or count < 0:
            raise ValueError("Invalid metric input")
    for amount in (company_expenses, customer_expenses):
        if type(amount) is not Decimal or not amount.is_finite() or amount < 0:
            raise ValueError("Invalid metric input")
    if (unique_client_count > completed or (completed > 0 and unique_client_count == 0)
            or classified_expense_count > result.expense_count):
        raise ValueError("Inconsistent metric input")
    if company_expenses + customer_expenses > result.total_amount:
        raise ValueError("Inconsistent expense totals")
    if classified_expense_count == result.expense_count and company_expenses + customer_expenses != result.total_amount:
        raise ValueError("Inconsistent expense totals")
    valid_duration = completed - result.completed_visits_without_duration
    valid_planned_duration = planned - result.planned_visits_without_duration
    valid_distance = completed - result.completed_visits_without_distance
    valid_value = completed - result.completed_visits_without_value
    if (result.completed_minutes < valid_duration
            or result.planned_minutes < valid_planned_duration
            or value_duration_minutes < valid_value
            or value_duration_minutes > result.completed_minutes
            or (valid_duration == 0 and result.completed_minutes != 0)
            or (valid_planned_duration == 0 and result.planned_minutes != 0)
            or (valid_distance == 0 and result.distance_km != 0)
            or (valid_value == 0 and result.service_value != 0)):
        raise ValueError("Inconsistent visit aggregates")
    values = {
        "unique_client_count": unique_client_count,
        "company_expenses": company_expenses,
        "customer_expenses": customer_expenses,
        "completed": completed,
        "planned": planned,
        "cancelled": result.cancelled_visit_count,
        "resolved": completed + result.cancelled_visit_count,
        "expenses": result.expense_count,
        "classified_expenses": classified_expense_count,
        "valid_duration": completed - result.completed_visits_without_duration,
        "valid_planned_duration": planned - result.planned_visits_without_duration,
        "valid_distance": completed - result.completed_visits_without_distance,
        "valid_value": completed - result.completed_visits_without_value,
        "value_duration_minutes": value_duration_minutes,
    }
    for field in ("completed_visit_count", "planned_visit_count", "cancelled_visit_count",
                  "completed_minutes", "planned_minutes", "distance_km", "service_value",
                  "total_amount", "expense_count"):
        values[field] = getattr(result, field)
    output = {}
    for identifier, metric in METRIC_REGISTRY.items():
        value = values[metric.numerator]
        numerator = value
        denominator = None
        calculable = True
        if metric.denominator is not None:
            denominator = values[metric.denominator]
            if denominator <= 0:
                calculable = False
                value = None
            else:
                value = Decimal(value) * Decimal(metric.multiplier) / Decimal(denominator)
        output[identifier] = assess_quality(value, metric.unit, values[metric.scope],
                                            values[metric.valid], calculable, metric.data_type == "int",
                                            numerator, denominator)
    return output
