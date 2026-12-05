from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class MetricValue:
    value: int | Decimal | None
    unit: str
    quality_status: str
    total_record_count: int
    valid_record_count: int
    missing_record_count: int
    coverage_percent: Decimal | None
    numerator: int | Decimal | None = None
    denominator: int | Decimal | None = None

    def __post_init__(self):
        for component in (self.numerator, self.denominator):
            if component is not None:
                if type(component) is int:
                    if component < 0:
                        raise ValueError("Invalid metric component")
                elif type(component) is Decimal:
                    if not component.is_finite() or component < 0:
                        raise ValueError("Invalid metric component")
                else:
                    raise ValueError("Invalid metric component")
        for count in (self.total_record_count, self.valid_record_count, self.missing_record_count):
            if type(count) is not int or count < 0:
                raise ValueError("Invalid metric record count")
        if self.valid_record_count + self.missing_record_count != self.total_record_count:
            raise ValueError("Inconsistent metric record counts")
        if self.quality_status not in ("complete", "partial", "unavailable", "no_data"):
            raise ValueError("Invalid metric quality status")
        if self.value is not None:
            if type(self.value) is int:
                if self.value < 0:
                    raise ValueError("Invalid metric value")
            elif type(self.value) is Decimal:
                if not self.value.is_finite() or self.value < 0:
                    raise ValueError("Invalid metric value")
            else:
                raise ValueError("Invalid metric value")
        if self.total_record_count == 0:
            if self.quality_status != "no_data" or self.coverage_percent is not None or self.value not in (None, 0):
                raise ValueError("Inconsistent metric quality")
        else:
            expected = Decimal(self.valid_record_count) * Decimal(100) / Decimal(self.total_record_count)
            if type(self.coverage_percent) is not Decimal or self.coverage_percent != expected:
                raise ValueError("Inconsistent metric coverage")
            if self.quality_status == "complete" and (self.missing_record_count != 0 or self.value is None):
                raise ValueError("Inconsistent metric quality")
            if self.quality_status == "partial" and (self.missing_record_count == 0 or self.valid_record_count == 0 or self.value is None):
                raise ValueError("Inconsistent metric quality")
            if self.quality_status == "unavailable" and self.value is not None:
                raise ValueError("Inconsistent metric quality")
            if self.quality_status == "no_data":
                raise ValueError("Inconsistent metric quality")


def assess_quality(value, unit, total, valid, calculable=True, empty_zero=False,
                   numerator=None, denominator=None):
    if type(total) is not int or type(valid) is not int or total < 0 or valid < 0 or valid > total:
        raise ValueError("Invalid metric record counts")
    missing = total - valid
    coverage = None
    status = "no_data"
    if total:
        coverage = Decimal(valid) * Decimal(100) / Decimal(total)
        status = "complete"
        if valid == 0 or not calculable:
            status = "unavailable"
        elif missing:
            status = "partial"
    if status == "unavailable" or (status == "no_data" and not empty_zero):
        value = None
    return MetricValue(value, unit, status, total, valid, missing, coverage,
                       numerator, denominator)
