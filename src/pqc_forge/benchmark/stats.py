"""Benchmark statistics with documented outlier and percentile rules."""

from __future__ import annotations

import math
import statistics

from ..models import BenchmarkStats


def percentile(sorted_values: list[float], fraction: float) -> float:
    """Linear-interpolation percentile (the common ``numpy`` default).

    ``fraction`` is in [0, 1]. For an empty list, returns 0.0.
    """
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    position = (len(sorted_values) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def compute_stats(
    samples_ns: list[int],
    *,
    outlier_method: str = "iqr",
    iqr_multiplier: float = 1.5,
) -> BenchmarkStats:
    """Compute milliseconds statistics from nanosecond samples.

    Outlier handling
    ----------------
    With ``outlier_method="iqr"``, samples outside
    ``[Q1 - k*IQR, Q3 + k*IQR]`` are excluded. If filtering would remove every
    sample, the original set is retained and ``outliers_excluded`` is zero.
    """
    if not samples_ns:
        raise ValueError("at least one benchmark sample is required")
    values = [sample / 1_000_000 for sample in samples_ns]
    original_count = len(values)
    if outlier_method == "iqr" and len(values) >= 4:
        ordered = sorted(values)
        q1 = percentile(ordered, 0.25)
        q3 = percentile(ordered, 0.75)
        iqr = q3 - q1
        low = q1 - iqr_multiplier * iqr
        high = q3 + iqr_multiplier * iqr
        filtered = [value for value in values if low <= value <= high]
        if filtered:
            values = filtered
    values_sorted = sorted(values)
    return BenchmarkStats(
        count=len(values),
        min=values_sorted[0],
        max=values_sorted[-1],
        mean=statistics.fmean(values),
        median=statistics.median(values),
        stdev=statistics.stdev(values) if len(values) > 1 else 0.0,
        p90=percentile(values_sorted, 0.90),
        p95=percentile(values_sorted, 0.95),
        p99=percentile(values_sorted, 0.99),
        outliers_excluded=original_count - len(values),
        unit="ms",
    )
