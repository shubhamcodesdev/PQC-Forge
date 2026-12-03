"""Forge core: lifecycle, jobs, orchestration, normalization, and policy gates."""

from __future__ import annotations

from .context import AppContext, application, config_file_candidates, create_context
from .jobs import Job, JobManager, JobStatus
from .normalize import report_document, report_summary
from .orchestrator import (
    run_benchmark_lab,
    run_doctor,
    run_fuzz_lab,
    run_interop_matrix,
    run_migration_assessment,
    run_scan,
    run_tests,
    run_tls_inspection,
)
from .policy import GateResult, evaluate_migration_gate, evaluate_scan_gate

__all__ = [
    "AppContext",
    "GateResult",
    "Job",
    "JobManager",
    "JobStatus",
    "application",
    "config_file_candidates",
    "create_context",
    "evaluate_migration_gate",
    "evaluate_scan_gate",
    "report_document",
    "report_summary",
    "run_benchmark_lab",
    "run_doctor",
    "run_fuzz_lab",
    "run_interop_matrix",
    "run_migration_assessment",
    "run_scan",
    "run_tests",
    "run_tls_inspection",
]
