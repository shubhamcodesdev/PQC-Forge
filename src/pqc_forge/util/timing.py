"""Timing helpers with explicit timeout semantics."""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import TypeVar

from ..errors import OperationTimeout

T = TypeVar("T")


@dataclass(slots=True)
class Timer:
    """Measure monotonic elapsed time in nanoseconds."""

    elapsed_ns: int = 0
    _start: int = 0

    def __enter__(self) -> Timer:
        self._start = time.perf_counter_ns()
        return self

    def __exit__(self, *_: object) -> None:
        self.elapsed_ns = time.perf_counter_ns() - self._start


def elapsed_ms(start_ns: int) -> float:
    """Return milliseconds elapsed since ``start_ns``."""
    return (time.perf_counter_ns() - start_ns) / 1_000_000


def run_with_timeout(
    function: Callable[[], T],
    *,
    timeout_seconds: float,
    description: str,
) -> T:
    """Run ``function`` in a worker thread and enforce a wall-clock timeout.

    Python threads cannot be forcibly killed. A timed-out operation is reported
    as a timeout and the process should be considered contaminated for
    long-running untrusted work. All provider operations are expected to be
    short-lived; this helper exists to prevent hangs from malformed input.
    """
    if timeout_seconds <= 0:
        return function()
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pqc-forge-op")
    future = executor.submit(function)
    try:
        return future.result(timeout=timeout_seconds)
    except FutureTimeout as exc:
        future.cancel()
        raise OperationTimeout(f"{description} exceeded {timeout_seconds:.3f}s timeout") from exc
    finally:
        # Do not block shutdown on a stuck worker; wait=False keeps the CLI responsive.
        executor.shutdown(wait=False, cancel_futures=True)
