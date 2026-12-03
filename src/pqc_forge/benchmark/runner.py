"""Reproducible PQC operation benchmarking.

Every result carries provider metadata, machine information, and the exact
configuration used. Benchmark numbers are never compared across environments
without those fields.
"""

from __future__ import annotations

import platform
import time
import tracemalloc
from collections.abc import Callable
from typing import TypeVar

from ..config import ForgeConfig
from ..errors import UnsupportedCapability
from ..models import BenchmarkReport, BenchmarkResult, Operation
from ..providers.base import Provider, canonical_algorithm, canonical_parameter_set
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from .stats import compute_stats

T = TypeVar("T")


def _environment(provider: Provider) -> dict[str, object]:
    info = platform_info().to_dict()
    info["processor"] = platform.processor() or "unknown"
    try:
        import psutil

        memory = psutil.virtual_memory()
        info["memory_total_bytes"] = int(memory.total)
        frequency = psutil.cpu_freq()
        if frequency:
            info["cpu_frequency_mhz"] = float(frequency.current)
    except Exception:
        info["memory_total_bytes"] = None
    info["provider_build"] = provider.probe().build_info
    return info


def _measure(
    function: Callable[[], object],
    *,
    warmup: int,
    trials: int,
    deadline: float,
) -> tuple[list[int], bool]:
    for _ in range(warmup):
        function()
    samples: list[int] = []
    truncated = False
    for _ in range(trials):
        if time.perf_counter() > deadline:
            truncated = True
            break
        start = time.perf_counter_ns()
        function()
        samples.append(time.perf_counter_ns() - start)
    return samples, truncated


def _memory_peak(function: Callable[[], object]) -> int | None:
    try:
        tracemalloc.start()
        function()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return int(peak)
    except Exception:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        return None


def _result(
    provider: Provider,
    family: str,
    parameter_set: str,
    operation: str,
    samples: list[int],
    config: ForgeConfig,
    *,
    sizes: dict[str, int] | None = None,
    memory: int | None = None,
    notes: str | None = None,
) -> BenchmarkResult:
    stats = compute_stats(
        samples,
        outlier_method=config.benchmark.outlier_method,
        iqr_multiplier=config.benchmark.iqr_multiplier,
    )
    return BenchmarkResult(
        algorithm=family,
        parameter_set=parameter_set,
        provider=provider.name,
        operation=operation,
        stats=stats,
        key_sizes=sizes or {},
        peak_memory_bytes=memory,
        notes=notes,
    )


def benchmark_algorithm(
    provider: Provider,
    algorithm: str,
    parameter_sets: list[str] | None,
    config: ForgeConfig,
) -> BenchmarkReport:
    """Benchmark key generation and primitive operations for one provider."""
    family = canonical_algorithm(algorithm)
    requested = (
        [canonical_parameter_set(value) for value in parameter_sets]
        if parameter_sets
        else [cap.parameter_set for cap in provider.capabilities() if cap.algorithm == family]
    )
    if not requested:
        raise UnsupportedCapability(
            f"provider {provider.name!r} does not advertise any {family} parameter sets"
        )
    warmup = config.benchmark.warmup_iterations
    trials = config.benchmark.trials
    deadline = time.perf_counter() + config.benchmark.timeout_seconds
    results: list[BenchmarkResult] = []
    errors: list[str] = []
    for parameter_set in requested:
        capability = provider.get_capability(family, parameter_set)
        if capability is None:
            errors.append(f"{parameter_set}: unsupported by provider")
            continue
        try:
            pair = provider.keygen(family, parameter_set)
        except Exception as exc:
            errors.append(f"{parameter_set}: key generation failed: {type(exc).__name__}")
            continue
        assert pair.private_key is not None
        private_key = pair.private_key
        sizes = {
            "public_key": len(pair.public_key),
            "private_key": len(private_key),
        }
        keygen_samples, truncated = _measure(
            lambda: provider.keygen(family, parameter_set),
            warmup=warmup,
            trials=trials,
            deadline=deadline,
        )
        if truncated:
            errors.append(f"{parameter_set}: benchmark time budget exhausted")
        results.append(
            _result(
                provider,
                family,
                parameter_set,
                Operation.KEYGEN.value,
                keygen_samples,
                config,
                sizes=sizes,
                memory=_memory_peak(lambda: provider.keygen(family, parameter_set))
                if config.benchmark.measure_memory
                else None,
            )
        )

        if family == "ML-KEM":
            shared, ciphertext = provider.encapsulate(family, parameter_set, pair.public_key)
            sizes["ciphertext"] = len(ciphertext)
            sizes["shared_secret"] = len(shared)
            encapsulate_samples, truncated = _measure(
                lambda: provider.encapsulate(family, parameter_set, pair.public_key),
                warmup=warmup,
                trials=trials,
                deadline=deadline,
            )
            if truncated:
                errors.append(
                    f"{parameter_set}: benchmark time budget exhausted during encapsulation"
                )
            results.append(
                _result(
                    provider,
                    family,
                    parameter_set,
                    Operation.ENCAPSULATE.value,
                    encapsulate_samples,
                    config,
                    sizes=dict(sizes),
                    memory=_memory_peak(
                        lambda: provider.encapsulate(family, parameter_set, pair.public_key)
                    )
                    if config.benchmark.measure_memory
                    else None,
                )
            )
            decapsulate_samples, truncated = _measure(
                lambda: provider.decapsulate(family, parameter_set, private_key, ciphertext),
                warmup=warmup,
                trials=trials,
                deadline=deadline,
            )
            if truncated:
                errors.append(
                    f"{parameter_set}: benchmark time budget exhausted during decapsulation"
                )
            results.append(
                _result(
                    provider,
                    family,
                    parameter_set,
                    Operation.DECAPSULATE.value,
                    decapsulate_samples,
                    config,
                    sizes=dict(sizes),
                    memory=_memory_peak(
                        lambda: provider.decapsulate(family, parameter_set, private_key, ciphertext)
                    )
                    if config.benchmark.measure_memory
                    else None,
                )
            )
        else:
            message = b"pqc-forge benchmark message"
            signature = provider.sign(family, parameter_set, private_key, message)
            sizes["signature"] = len(signature)
            sign_samples, truncated = _measure(
                lambda: provider.sign(family, parameter_set, private_key, message),
                warmup=warmup,
                trials=trials,
                deadline=deadline,
            )
            if truncated:
                errors.append(f"{parameter_set}: benchmark time budget exhausted during signing")
            results.append(
                _result(
                    provider,
                    family,
                    parameter_set,
                    Operation.SIGN.value,
                    sign_samples,
                    config,
                    sizes=dict(sizes),
                    memory=_memory_peak(
                        lambda: provider.sign(family, parameter_set, private_key, message)
                    )
                    if config.benchmark.measure_memory
                    else None,
                )
            )
            verify_samples, truncated = _measure(
                lambda: provider.verify(family, parameter_set, pair.public_key, message, signature),
                warmup=warmup,
                trials=trials,
                deadline=deadline,
            )
            if truncated:
                errors.append(
                    f"{parameter_set}: benchmark time budget exhausted during verification"
                )
            results.append(
                _result(
                    provider,
                    family,
                    parameter_set,
                    Operation.VERIFY.value,
                    verify_samples,
                    config,
                    sizes=dict(sizes),
                    memory=_memory_peak(
                        lambda: provider.verify(
                            family, parameter_set, pair.public_key, message, signature
                        )
                    )
                    if config.benchmark.measure_memory
                    else None,
                )
            )
    return BenchmarkReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        environment=_environment(provider),
        configuration=config.benchmark.model_dump(mode="json"),
        results=results,
        limitations=benchmark_limitations(),
        errors=errors,
    )


def benchmark_limitations() -> list[str]:
    return [
        "Results are specific to this machine, operating system, Python runtime, and provider build.",
        "Python call overhead is included; native provider performance may differ in other call paths.",
        "Memory measurements use tracemalloc and cover Python allocations, not all native allocations.",
        "Outliers are removed with the documented IQR rule; inspect the raw configuration before comparing runs.",
        "Benchmarks do not establish side-channel resistance, constant-time behavior, or FIPS validation.",
        "A time budget can truncate a benchmark; truncated runs are reported in the errors field.",
    ]
