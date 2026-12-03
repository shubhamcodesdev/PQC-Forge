"""CI policy gates."""

from __future__ import annotations

from pathlib import Path

from pqc_forge.config import ForgeConfig
from pqc_forge.core import evaluate_migration_gate, evaluate_scan_gate
from pqc_forge.inventory import scan_project
from pqc_forge.migration import assess_project


def test_scan_gate_none_passes(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    result = evaluate_scan_gate(report, fail_on="none")
    assert result.passed is True
    assert result.counts["high"] > 0


def test_scan_gate_high_fails(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    result = evaluate_scan_gate(report, fail_on="high")
    assert result.passed is False
    assert "high" in result.reason


def test_scan_gate_critical_passes(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    result = evaluate_scan_gate(report, fail_on="critical")
    assert result.passed is True


def test_scan_gate_pqc_missing(vulnerable_project: Path, config: ForgeConfig) -> None:
    report = scan_project(vulnerable_project, config)
    result = evaluate_scan_gate(report, fail_on="none", fail_on_pqc_missing=True)
    assert result.passed is False
    assert "post-quantum" in result.reason


def test_migration_gate(sample_project: Path, config: ForgeConfig) -> None:
    report = assess_project(sample_project, config)
    assert evaluate_migration_gate(report, fail_on="critical").passed is True
    assert evaluate_migration_gate(report, fail_on="high").passed is False
