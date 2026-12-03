"""In-process job management for long-running operations.

Jobs are intentionally in-process and ephemeral. Persistent execution history is
provided by the report store; this layer only makes concurrent CLI or library
operations observable and cancellable at a coarse level.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Generic, TypeVar

from ..errors import ForgeError, OperationTimeout
from ..util.timing import run_with_timeout

T = TypeVar("T")


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


@dataclass
class Job(Generic[T]):
    id: str
    name: str
    status: JobStatus = JobStatus.PENDING
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    result: T | None = None


class JobManager:
    """Thread-safe registry of in-process jobs."""

    def __init__(self) -> None:
        self._jobs: dict[str, Job[Any]] = {}
        self._lock = threading.Lock()

    def create(self, name: str) -> Job[Any]:
        job: Job[Any] = Job(id=uuid.uuid4().hex, name=name)
        with self._lock:
            self._jobs[job.id] = job
        return job

    def get(self, job_id: str) -> Job[Any] | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> list[Job[Any]]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda job: job.created_at, reverse=True)

    def run(
        self,
        name: str,
        function: Callable[[], T],
        *,
        timeout_seconds: float | None = None,
    ) -> Job[T]:
        job = Job[T](id=uuid.uuid4().hex, name=name, status=JobStatus.RUNNING)
        job.started_at = datetime.now(UTC).isoformat()
        with self._lock:
            self._jobs[job.id] = job
        try:
            if timeout_seconds is not None:
                job.result = run_with_timeout(
                    function, timeout_seconds=timeout_seconds, description=name
                )
            else:
                job.result = function()
        except OperationTimeout as exc:
            job.status = JobStatus.TIMED_OUT
            job.error = str(exc)
        except ForgeError as exc:
            job.status = JobStatus.FAILED
            job.error = str(exc)
        except Exception as exc:
            job.status = JobStatus.FAILED
            job.error = f"{type(exc).__name__}: {exc}"
        else:
            job.status = JobStatus.SUCCEEDED
        finally:
            job.finished_at = datetime.now(UTC).isoformat()
        return job
