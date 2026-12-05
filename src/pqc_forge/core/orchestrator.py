"""High-level orchestration used by the CLI and library consumers."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from typing import Any

from ..adversarial import run_adversarial_suite, run_fuzz
from ..benchmark import benchmark_algorithm
from ..errors import UnsupportedCapability
from ..interop import run_interop
from ..inventory import scan_project
from ..lab import load_vector_directory, run_functional_tests, run_kat
from ..logging import get_logger
from ..migration import assess_project
from ..models import (
    BenchmarkReport,
    FunctionalReport,
    FuzzReport,
    InteropReport,
    KatReport,
    MigrationReport,
    ScanReport,
    TlsReport,
)
from ..providers import canonical_algorithm
from ..tls import inspect_tls
from ..util.platform import platform_info, tool_metadata
from .context import AppContext

log = get_logger("core.orchestrator")


def run_scan(context: AppContext, target: str | Path, *, save: bool = True) -> ScanReport:
    report = scan_project(target, context.config)
    if save:
        context.save(report)
    return report


def run_tests(
    context: AppContext,
    provider_name: str | None,
    algorithm: str,
    parameter_sets: list[str] | None,
    *,
    run_known_answers: bool = True,
    run_functional: bool = True,
    save: bool = True,
) -> tuple[KatReport | None, FunctionalReport | None]:
    provider = context.provider(provider_name)
    family = canonical_algorithm(algorithm)
    kat_report: KatReport | None = None
    functional_report: FunctionalReport | None = None
    if run_known_answers:
        vectors = load_vector_directory(context.config.lab.vector_dir)
        try:
            kat_report = run_kat(
                provider,
                family,
                parameter_sets,
                vectors,
                timeout_seconds=context.config.interop.timeout_seconds,
                config=context.config,
            )
        except UnsupportedCapability as exc:
            log.warning("known-answer tests unavailable: %s", exc)
        else:
            if save:
                context.save(kat_report)
    if run_functional:
        functional_report = run_functional_tests(
            provider,
            family,
            parameter_sets,
            context.config,
            timeout_seconds=context.config.interop.timeout_seconds,
        )
        if save:
            context.save(functional_report)
    return kat_report, functional_report


def run_interop_matrix(
    context: AppContext,
    *,
    algorithms: list[str] | None = None,
    parameter_sets: list[str] | None = None,
    save: bool = True,
) -> InteropReport:
    report = run_interop(
        context.registry,
        context.config,
        algorithms=algorithms,
        parameter_sets=parameter_sets,
    )
    if save:
        context.save(report)
    return report


def run_benchmark_lab(
    context: AppContext,
    provider_name: str | None,
    algorithm: str,
    parameter_sets: list[str] | None,
    *,
    save: bool = True,
) -> BenchmarkReport:
    provider = context.provider(provider_name)
    report = benchmark_algorithm(provider, algorithm, parameter_sets, context.config)
    if save:
        context.save(report)
    return report


def run_fuzz_lab(
    context: AppContext,
    provider_name: str | None,
    algorithm: str,
    parameter_set: str,
    *,
    operation: str,
    iterations: int | None = None,
    seed: int | None = None,
    engine: str = "builtin",
    suite: bool = False,
    save: bool = True,
) -> FuzzReport:
    provider = context.provider(provider_name)
    if suite:
        report = run_adversarial_suite(provider, algorithm, parameter_set, context.config)
    else:
        report = run_fuzz(
            provider,
            algorithm,
            parameter_set,
            operation=operation,
            config=context.config,
            iterations=iterations,
            seed=seed,
            engine=engine,
        )
    if save:
        context.save(report)
    return report


def run_tls_inspection(
    context: AppContext,
    target: str,
    *,
    port: int = 443,
    authorized: bool = False,
    save: bool = True,
) -> TlsReport:
    report = inspect_tls(target, port=port, config=context.config, authorized=authorized)
    if save:
        context.save(report)
    return report


def run_migration_assessment(
    context: AppContext,
    target: str | Path,
    *,
    policy_path: Path | None = None,
    save: bool = True,
) -> MigrationReport:
    report = assess_project(target, context.config, policy_path=policy_path)
    if save:
        context.save(report)
    return report


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def run_doctor(context: AppContext) -> dict[str, Any]:
    """Perform real environment checks and report limitations honestly."""
    checks: list[dict[str, str]] = []
    version_ok = sys.version_info >= (3, 11)
    checks.append(
        _check(
            "python",
            "ok" if version_ok else "fail",
            f"{sys.version.split()[0]} (requires >=3.11)",
        )
    )
    for label, directory in (
        ("data-directory", context.config.general.data_dir),
        ("output-directory", context.config.general.output_dir),
    ):
        try:
            directory.mkdir(parents=True, exist_ok=True)
            probe = directory / ".pqc-forge-write-test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            checks.append(_check(label, "fail", f"not writable: {exc}"))
        else:
            checks.append(_check(label, "ok", f"writable: {directory}"))
    if context.config.storage.enabled:
        if context.store is None:
            checks.append(_check("storage", "fail", "SQLite store could not be initialized"))
        else:
            checks.append(
                _check(
                    "storage",
                    "ok",
                    f"{context.store.count()} report(s) in {context.config.storage.path}",
                )
            )
    else:
        checks.append(_check("storage", "warn", "result persistence is disabled"))

    providers: list[dict[str, Any]] = []
    for info in context.registry.probe_all():
        providers.append(info.model_dump(mode="json"))
        status = "ok" if info.available else "warn"
        detail = (
            f"{info.name} {info.version}: {len(info.capabilities)} capability group(s)"
            if info.available
            else f"{info.name}: {info.error}"
        )
        checks.append(_check(f"provider-{info.name}", status, detail))

    vector_dir = context.config.lab.vector_dir
    vector_files = sorted(vector_dir.glob("*.json")) if vector_dir.exists() else []
    checks.append(
        _check(
            "vectors",
            "ok" if vector_files else "warn",
            f"{len(vector_files)} vector file(s) in {vector_dir}",
        )
    )
    checks.append(
        _check(
            "openssl-cli",
            "ok" if shutil.which("openssl") else "warn",
            shutil.which("openssl")
            or "not found on PATH; OpenSSL CLI provider will be unavailable",
        )
    )
    for module, label in (("atheris", "atheris"), ("oqs", "liboqs-python")):
        found = importlib.util.find_spec(module) is not None
        checks.append(
            _check(
                f"optional-{label}",
                "ok" if found else "info",
                "installed" if found else "not installed; optional feature unavailable",
            )
        )
    checks.append(
        _check(
            "offline-mode",
            "ok" if context.config.general.offline else "info",
            "enabled; no external uploads are performed by PQC-Forge"
            if context.config.general.offline
            else "PQC-Forge performs no automatic external uploads",
        )
    )
    overall = "ok"
    if any(check["status"] == "fail" for check in checks):
        overall = "fail"
    elif any(check["status"] == "warn" for check in checks):
        overall = "warn"
    return {
        "tool": tool_metadata(),
        "platform": platform_info().to_dict(),
        "status": overall,
        "checks": checks,
        "providers": providers,
        "limitations": [
            "Doctor checks local availability and configuration; they do not validate cryptographic correctness.",
            "A missing optional provider or tool is reported as a warning, not a platform failure.",
        ],
    }
