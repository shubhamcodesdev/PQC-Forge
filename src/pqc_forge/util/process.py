"""Process-isolated execution for untrusted provider operations.

Python threads cannot be forcibly stopped. A malformed input that hangs inside
a native provider call would therefore leave a thread running after the timeout
is reported. This module runs provider operations in a persistent child
process. A timeout or crash kills the entire process tree, and the next call
starts a fresh worker.

The worker rebuilds the provider from a name and a small, picklable options
mapping. Provider objects themselves are never pickled because they may hold
module handles, file descriptors, or native state.
"""

from __future__ import annotations

import contextlib
import multiprocessing
import os
import threading
import time
from collections.abc import Mapping
from multiprocessing.connection import Connection, wait
from multiprocessing.process import BaseProcess
from typing import Any, cast

import psutil

from ..errors import (
    ForgeError,
    OperationTimeout,
    ProviderError,
    ProviderUnavailable,
    UnsupportedCapability,
    ValidationError,
    WorkerCrashed,
)

PROCESS_PROVIDERS = frozenset({"cryptography", "openssl", "liboqs"})

_ERROR_TYPES: dict[str, type[ForgeError]] = {
    "ForgeError": ForgeError,
    "ProviderError": ProviderError,
    "ProviderUnavailable": ProviderUnavailable,
    "UnsupportedCapability": UnsupportedCapability,
    "ValidationError": ValidationError,
    "OperationTimeout": OperationTimeout,
    "WorkerCrashed": WorkerCrashed,
}


def supports_process_isolation(provider_name: str) -> bool:
    """Return true when the worker can reconstruct this provider by name."""
    return provider_name in PROCESS_PROVIDERS


def _build_provider(name: str, options: Mapping[str, Any]) -> Any:
    if name == "cryptography":
        from ..providers.cryptography_provider import CryptographyProvider

        return CryptographyProvider()
    if name == "openssl":
        from ..providers.openssl_provider import OpenSSLCLIProvider

        return OpenSSLCLIProvider(
            openssl_path=options.get("openssl_path"),
            timeout_seconds=float(options.get("timeout_seconds", 10.0)),
        )
    if name == "liboqs":
        from ..providers.liboqs_provider import LibOQSProvider

        return LibOQSProvider(
            liboqs_path=options.get("liboqs_path"),
            timeout_seconds=float(options.get("timeout_seconds", 10.0)),
        )
    raise ProviderUnavailable(f"provider {name!r} cannot be rebuilt in a worker process")


def _error_payload(exc: BaseException) -> dict[str, str]:
    return {"type": type(exc).__name__, "message": str(exc)}


def _exception_from_payload(payload: Any) -> Exception:
    if not isinstance(payload, dict):
        return ProviderError("worker returned an invalid error payload")
    name = str(payload.get("type", "ProviderError"))
    message = str(payload.get("message", "worker operation failed"))
    if name == "ValueError":
        return ValueError(message)
    error_type = _ERROR_TYPES.get(name)
    if error_type is not None:
        return error_type(message)
    return ProviderError(f"{name}: {message}")


def _dispatch(provider: Any, operation: str, payload: Mapping[str, Any]) -> Any:
    if operation == "ping":
        return {"provider": getattr(provider, "name", "unknown")}
    if operation == "sleep":
        time.sleep(float(payload.get("seconds", 0.0)))
        return None
    if operation == "crash":
        os._exit(int(payload.get("code", 17)))
    if operation == "spawn_child":
        import subprocess
        import sys

        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            shell=False,
        )
        return {"pid": child.pid}

    algorithm = str(payload["algorithm"])
    parameter_set = str(payload["parameter_set"])
    if operation == "keygen":
        pair = provider.keygen(algorithm, parameter_set)
        return {
            "public_key": pair.public_key,
            "private_key": pair.private_key,
            "encoding": pair.encoding,
        }
    if operation == "keygen_from_seed":
        pair = provider.keygen_from_seed(algorithm, parameter_set, bytes(payload["seed"]))
        return {
            "public_key": pair.public_key,
            "private_key": pair.private_key,
            "encoding": pair.encoding,
        }
    if operation == "encapsulate":
        return provider.encapsulate(algorithm, parameter_set, bytes(payload["public_key"]))
    if operation == "decapsulate":
        return provider.decapsulate(
            algorithm,
            parameter_set,
            bytes(payload["private_key"]),
            bytes(payload["ciphertext"]),
        )
    if operation == "sign":
        context = payload.get("context")
        return provider.sign(
            algorithm,
            parameter_set,
            bytes(payload["private_key"]),
            bytes(payload["message"]),
            context=bytes(context) if context is not None else None,
        )
    if operation == "verify":
        context = payload.get("context")
        return provider.verify(
            algorithm,
            parameter_set,
            bytes(payload["public_key"]),
            bytes(payload["message"]),
            bytes(payload["signature"]),
            context=bytes(context) if context is not None else None,
        )
    if operation == "validate_public_key":
        valid, reason = provider.validate_public_key(
            algorithm, parameter_set, bytes(payload["public_key"])
        )
        return {"valid": bool(valid), "reason": str(reason)}
    if operation == "capabilities":
        return [capability.model_dump(mode="json") for capability in provider.capabilities()]
    raise UnsupportedCapability(f"unknown worker operation: {operation}")


def _worker_main(connection: Connection, name: str, options: Mapping[str, Any]) -> None:
    try:
        provider = _build_provider(name, options)
    except Exception as exc:  # pragma: no cover - exercised by provider failures
        try:
            connection.send(("startup_error", f"{type(exc).__name__}: {exc}"))
        finally:
            connection.close()
        return
    try:
        connection.send(("ready", name))
    except (BrokenPipeError, EOFError, OSError):
        connection.close()
        return
    while True:
        try:
            message = connection.recv()
        except (EOFError, OSError):
            break
        if message is None:
            break
        request_id, operation, payload = message
        if operation == "__shutdown__":
            break
        try:
            result = _dispatch(provider, str(operation), payload)
        except Exception as exc:
            try:
                connection.send((request_id, "error", _error_payload(exc)))
            except (BrokenPipeError, EOFError, OSError):
                break
        else:
            try:
                connection.send((request_id, "ok", result))
            except (BrokenPipeError, EOFError, OSError):
                break
    with contextlib.suppress(Exception):
        provider.close()
    connection.close()


def _as_connection(connection: object) -> Connection:
    """Narrow a platform-specific pipe handle to the common connection type."""
    return cast(Connection, connection)


def _child_processes(process: BaseProcess) -> list[psutil.Process]:
    try:
        children: list[psutil.Process] = psutil.Process(process.pid).children(recursive=True)
        return children
    except psutil.Error:
        return []


def _terminate_psutil_processes(processes: list[psutil.Process]) -> None:
    for item in processes:
        try:
            item.terminate()
        except psutil.NoSuchProcess:
            pass
        except psutil.Error:
            pass
    if processes:
        _, alive = psutil.wait_procs(processes, timeout=2.0)
        for item in alive:
            try:
                item.kill()
            except psutil.NoSuchProcess:
                pass
            except psutil.Error:
                pass


def _terminate_tree(
    process: BaseProcess, known_children: list[psutil.Process] | None = None
) -> None:
    """Terminate a worker and every descendant, including native children."""
    parent: psutil.Process | None = None
    children = list(known_children or [])
    try:
        parent = psutil.Process(process.pid)
        children.extend(parent.children(recursive=True))
    except psutil.NoSuchProcess:
        parent = None
    except psutil.Error:
        parent = None

    # Deduplicate while preserving order.
    unique_children = list({child.pid: child for child in children}.values())
    _terminate_psutil_processes(unique_children)
    if parent is not None:
        _terminate_psutil_processes([parent])
    with contextlib.suppress(AssertionError, ValueError):
        process.join(timeout=2.0)
    if process.is_alive():
        with contextlib.suppress(AssertionError, ValueError):
            process.kill()
        process.join(timeout=1.0)


class ProcessWorker:
    """Persistent child process that executes provider operations by name."""

    def __init__(
        self,
        provider_name: str,
        provider_options: Mapping[str, Any] | None = None,
        *,
        startup_timeout_seconds: float = 15.0,
    ) -> None:
        if not supports_process_isolation(provider_name):
            raise ProviderUnavailable(
                f"provider {provider_name!r} cannot be isolated in a worker process"
            )
        self._provider_name = provider_name
        self._provider_options = dict(provider_options or {})
        self._startup_timeout = startup_timeout_seconds
        self._process: BaseProcess | None = None
        self._connection: Connection | None = None
        self._next_request_id = 0
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        if self._process is not None and self._process.is_alive() and self._connection is not None:
            return
        self._discard()
        context = multiprocessing.get_context("spawn")
        parent_connection, child_connection = context.Pipe(duplex=True)
        process = context.Process(
            target=_worker_main,
            args=(child_connection, self._provider_name, self._provider_options),
            name=f"pqc-forge-worker-{self._provider_name}",
            daemon=True,
        )
        process.start()
        child_connection.close()
        try:
            if not parent_connection.poll(self._startup_timeout):
                raise ProviderUnavailable(
                    f"worker for provider {self._provider_name!r} did not start within "
                    f"{self._startup_timeout:.3f}s"
                )
            message = parent_connection.recv()
        except (EOFError, OSError) as exc:
            _terminate_tree(process)
            parent_connection.close()
            raise ProviderUnavailable(
                f"worker for provider {self._provider_name!r} exited during startup"
            ) from exc
        except Exception:
            _terminate_tree(process)
            parent_connection.close()
            raise
        if not isinstance(message, tuple) or not message:
            _terminate_tree(process)
            parent_connection.close()
            raise ProviderUnavailable("worker returned an invalid startup message")
        if message[0] != "ready":
            _terminate_tree(process)
            parent_connection.close()
            detail = message[1] if len(message) > 1 else "unknown startup failure"
            raise ProviderUnavailable(
                f"worker for provider {self._provider_name!r} failed to initialize: {detail}"
            )
        self._process = process
        self._connection = _as_connection(parent_connection)

    def call(
        self,
        operation: str,
        payload: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float,
        description: str,
    ) -> Any:
        """Execute one operation, killing and discarding the worker on timeout."""
        with self._lock:
            self._ensure_started()
            assert self._process is not None
            assert self._connection is not None
            self._next_request_id += 1
            request_id = self._next_request_id
            try:
                self._connection.send((request_id, operation, dict(payload or {})))
            except (BrokenPipeError, EOFError, OSError) as exc:
                self._discard()
                raise WorkerCrashed(
                    f"{description}: worker exited before accepting the request"
                ) from exc

            deadline = time.monotonic() + max(0.0, timeout_seconds)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._discard()
                    raise OperationTimeout(f"{description} exceeded {timeout_seconds:.3f}s timeout")
                try:
                    ready = wait([self._connection], timeout=remaining)
                except (OSError, ValueError) as exc:
                    self._discard()
                    raise WorkerCrashed(f"{description}: worker connection failed") from exc
                if not ready:
                    self._discard()
                    raise OperationTimeout(f"{description} exceeded {timeout_seconds:.3f}s timeout")
                try:
                    response = self._connection.recv()
                except (EOFError, OSError) as exc:
                    self._discard()
                    raise WorkerCrashed(f"{description}: worker exited without a result") from exc
                if not isinstance(response, tuple) or len(response) != 3:
                    self._discard()
                    raise WorkerCrashed(f"{description}: worker returned an invalid response")
                response_id, status, body = response
                if response_id != request_id:
                    self._discard()
                    raise WorkerCrashed(f"{description}: worker returned a mismatched response")
                if status == "ok":
                    return body
                raise _exception_from_payload(body)

    def _discard(self) -> None:
        process = self._process
        connection = self._connection
        self._process = None
        self._connection = None
        if connection is not None:
            with contextlib.suppress(OSError):
                connection.close()
        if process is not None:
            _terminate_tree(process)

    def close(self) -> None:
        """Ask the worker to exit, then force-kill any remaining descendants."""
        with self._lock:
            connection = self._connection
            process = self._process
            children = _child_processes(process) if process is not None else []
            if connection is not None:
                with contextlib.suppress(BrokenPipeError, EOFError, OSError):
                    connection.send((0, "__shutdown__", {}))
            if process is not None:
                process.join(timeout=0.5)
            self._process = None
            self._connection = None
            if connection is not None:
                with contextlib.suppress(OSError):
                    connection.close()
            if process is not None:
                _terminate_tree(process, known_children=children)

    def __enter__(self) -> ProcessWorker:
        self._ensure_started()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def provider_name(self) -> str:
        return self._provider_name
