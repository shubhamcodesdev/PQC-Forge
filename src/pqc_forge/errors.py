"""Typed error hierarchy and stable process exit codes."""

from __future__ import annotations

from enum import IntEnum
from typing import Any


class ExitCode(IntEnum):
    """Stable process exit codes used by the CLI.

    Scripts and CI systems may rely on these values. They are part of the
    public interface of PQC-Forge.
    """

    OK = 0
    FAILURE = 1
    USAGE = 2
    VALIDATION_FAILED = 3
    UNSUPPORTED = 4
    SECURITY_REFUSED = 5
    NETWORK_ERROR = 6
    TIMEOUT = 7


class ForgeError(Exception):
    """Base class for all expected PQC-Forge failures.

    Parameters
    ----------
    message:
        Human readable explanation. Must never contain secret material.
    exit_code:
        Process exit code associated with the failure.
    details:
        Optional structured context. Must not contain secret material.
    """

    exit_code: ExitCode = ExitCode.FAILURE

    def __init__(
        self,
        message: str,
        *,
        exit_code: ExitCode | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code or type(self).exit_code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation safe for reporting."""
        return {
            "error": type(self).__name__,
            "message": self.message,
            "exit_code": int(self.exit_code),
            "details": self.details,
        }


class ConfigError(ForgeError):
    """Configuration file or environment is invalid."""

    exit_code = ExitCode.USAGE


class UsageError(ForgeError):
    """The user supplied invalid command arguments."""

    exit_code = ExitCode.USAGE


class ValidationError(ForgeError):
    """Input validation failed (paths, formats, parameters)."""

    exit_code = ExitCode.VALIDATION_FAILED


class ProviderError(ForgeError):
    """A cryptographic provider failed unexpectedly."""


class ProviderUnavailable(ProviderError):
    """A provider is not installed, not executable, or not loadable."""

    exit_code = ExitCode.UNSUPPORTED


class UnsupportedCapability(ProviderError):
    """The provider does not support the requested algorithm or operation."""

    exit_code = ExitCode.UNSUPPORTED


class TestFailure(ForgeError):
    """A cryptographic test or known-answer test did not pass."""

    exit_code = ExitCode.VALIDATION_FAILED


class SecurityRefusal(ForgeError):
    """An operation was refused by a safety or authorization policy."""

    exit_code = ExitCode.SECURITY_REFUSED


class NetworkError(ForgeError):
    """A network operation failed."""

    exit_code = ExitCode.NETWORK_ERROR


class OperationTimeout(ForgeError):
    """An operation exceeded its configured timeout."""

    exit_code = ExitCode.TIMEOUT


class WorkerCrashed(ForgeError):
    """An isolated worker process terminated before returning a result.

    This is distinct from a timeout: the worker may have hit a native crash,
    exhausted memory, or called ``os._exit``. The worker is discarded and a
    fresh one is started for the next operation.
    """

    exit_code = ExitCode.FAILURE


class StorageError(ForgeError):
    """Local result persistence failed."""


class ReportError(ForgeError):
    """Report generation failed."""
