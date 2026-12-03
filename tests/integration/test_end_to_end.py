"""End-to-end subsystem integration."""

from __future__ import annotations

import json
from pathlib import Path

from pqc_forge.config import ForgeConfig
from pqc_forge.core import application
from pqc_forge.core.orchestrator import (
    run_benchmark_lab,
    run_fuzz_lab,
    run_interop_matrix,
    run_migration_assessment,
    run_scan,
    run_tests,
)
from pqc_forge.reporting import render_html, render_json, render_sarif, validate_report


def test_all_engines_work_together(sample_project: Path, config: ForgeConfig) -> None:
    with application(config) as context:
        scan = run_scan(context, sample_project, save=False)
        assert scan.summary.files_scanned >= 1

        migration = run_migration_assessment(context, sample_project, save=False)
        assert migration.inventory_summary.files_scanned == scan.summary.files_scanned

        interop = run_interop_matrix(context, algorithms=["ml-kem"], save=False)
        assert interop.summary.failed == 0

        benchmark = run_benchmark_lab(context, "cryptography", "ml-kem", ["ML-KEM-768"], save=False)
        assert benchmark.results

        fuzz = run_fuzz_lab(
            context,
            "cryptography",
            "ml-kem",
            "ML-KEM-768",
            operation="decapsulate",
            iterations=5,
            seed=11,
            save=False,
        )
        assert fuzz.iterations == 5
        assert fuzz.findings == []

        kat, functional = run_tests(
            context,
            "cryptography",
            "ml-kem",
            ["ML-KEM-768"],
            save=False,
        )
        assert kat is not None
        assert kat.summary.failed == 0
        assert functional is not None
        assert functional.summary.failed == 0


def test_reports_round_trip_through_json(sample_project: Path, config: ForgeConfig) -> None:
    with application(config) as context:
        report = run_scan(context, sample_project, save=False)
    payload = json.loads(render_json(report))
    validated = validate_report(payload, "inventory")
    assert validated.model_dump(mode="json") == payload
    assert "<html" in render_html(report)
    assert json.loads(render_sarif(report))["version"] == "2.1.0"
