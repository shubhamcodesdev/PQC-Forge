"""Benchmark laboratory."""

from __future__ import annotations

from .runner import benchmark_algorithm, benchmark_limitations
from .stats import compute_stats, percentile

__all__ = ["benchmark_algorithm", "benchmark_limitations", "compute_stats", "percentile"]
