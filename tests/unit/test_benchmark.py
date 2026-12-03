"""Benchmark statistics and runner behavior."""

from __future__ import annotations

import pytest

from pqc_forge.benchmark import benchmark_algorithm, compute_stats, percentile
from pqc_forge.config import ForgeConfig
from pqc_forge.providers import Provider


def test_percentile_endpoints() -> None:
    values = [1.0, 2.0, 3.0, 4.0]
    assert percentile(values, 0.0) == 1.0
    assert percentile(values, 1.0) == 4.0
    assert percentile(values, 0.5) == 2.5
    assert percentile([], 0.5) == 0.0


def test_compute_stats_basic() -> None:
    stats = compute_stats([1_000_000, 2_000_000, 3_000_000, 4_000_000], outlier_method="none")
    assert stats.count == 4
    assert stats.min == 1.0
    assert stats.max == 4.0
    assert stats.median == 2.5
    assert stats.mean == 2.5
    assert stats.unit == "ms"
    assert stats.outliers_excluded == 0


def test_iqr_outlier_removal() -> None:
    samples = [1_000_000, 1_100_000, 1_200_000, 1_150_000, 900_000_000]
    stats = compute_stats(samples, outlier_method="iqr")
    assert stats.outliers_excluded == 1
    assert stats.max < 900.0


def test_outlier_removal_keeps_at_least_one_sample() -> None:
    stats = compute_stats([1_000_000], outlier_method="iqr")
    assert stats.count == 1


def test_empty_samples_raise() -> None:
    with pytest.raises(ValueError):
        compute_stats([])


def test_benchmark_kem(provider: Provider, config: ForgeConfig) -> None:
    report = benchmark_algorithm(provider, "ml-kem", ["ML-KEM-768"], config)
    operations = {result.operation for result in report.results}
    assert operations == {"keygen", "encapsulate", "decapsulate"}
    assert all(result.stats.count >= 1 for result in report.results)
    assert report.environment["provider_build"]
    assert report.configuration["trials"] == config.benchmark.trials
    assert report.limitations


def test_benchmark_signature(provider: Provider, config: ForgeConfig) -> None:
    report = benchmark_algorithm(provider, "ml-dsa", ["ML-DSA-44"], config)
    operations = {result.operation for result in report.results}
    assert operations == {"keygen", "sign", "verify"}
    assert all(result.key_sizes.get("public_key") for result in report.results)
