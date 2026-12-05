"""Process-isolated worker timeouts, crash detection, and cleanup."""

from __future__ import annotations

import time

import psutil
import pytest

from pqc_forge.errors import OperationTimeout, ProviderUnavailable, WorkerCrashed
from pqc_forge.util.process import ProcessWorker


def test_worker_ping_and_restart_after_timeout() -> None:
    worker = ProcessWorker("cryptography")
    try:
        assert worker.call("ping", {}, timeout_seconds=10.0, description="ping")["provider"] == (
            "cryptography"
        )
        with pytest.raises(OperationTimeout):
            worker.call(
                "sleep",
                {"seconds": 5.0},
                timeout_seconds=0.2,
                description="sleep",
            )
        # The timed-out worker was killed; the next call must start a fresh one.
        assert worker.call("ping", {}, timeout_seconds=10.0, description="ping")["provider"] == (
            "cryptography"
        )
    finally:
        worker.close()


def test_worker_detects_crash_and_restarts() -> None:
    worker = ProcessWorker("cryptography")
    try:
        with pytest.raises(WorkerCrashed):
            worker.call("crash", {"code": 3}, timeout_seconds=10.0, description="crash")
        assert worker.call("ping", {}, timeout_seconds=10.0, description="ping")["provider"] == (
            "cryptography"
        )
    finally:
        worker.close()


def test_worker_kills_descendant_processes() -> None:
    worker = ProcessWorker("cryptography")
    try:
        result = worker.call("spawn_child", {}, timeout_seconds=10.0, description="spawn child")
        child_pid = int(result["pid"])
        assert psutil.pid_exists(child_pid)
    finally:
        worker.close()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and psutil.pid_exists(child_pid):
        time.sleep(0.05)
    assert not psutil.pid_exists(child_pid)


def test_worker_rejects_unknown_provider() -> None:
    with pytest.raises(ProviderUnavailable):
        ProcessWorker("not-a-provider")
