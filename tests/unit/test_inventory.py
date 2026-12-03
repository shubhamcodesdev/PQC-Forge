"""Heuristic inventory scanning."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.errors import ValidationError
from pqc_forge.inventory import scan_project
from pqc_forge.models import FindingContext, QuantumRisk


def test_scan_finds_classical_and_pqc(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    algorithms = {finding.algorithm for finding in report.findings}
    assert "RSA" in algorithms
    assert "ML-KEM" in algorithms
    assert report.summary.files_scanned >= 4
    assert report.summary.classical_references > 0
    assert report.summary.pqc_references > 0
    assert report.summary.hybrid_references > 0
    assert report.limitations
    assert report.tool["name"] == "pqc-forge"


def test_scan_marks_inline_suppression(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    suppressed = [finding for finding in report.findings if finding.suppressed]
    assert suppressed
    assert all(finding.suppression_reason for finding in suppressed)
    assert report.summary.findings_suppressed == len(suppressed)


def test_scan_classifies_tls_context(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    tls = [finding for finding in report.findings if finding.family.value == "tls"]
    assert tls
    assert any(finding.context is FindingContext.CONFIGURATION for finding in tls)
    assert any(finding.quantum_risk is QuantumRisk.UNKNOWN for finding in tls)


def test_scan_rejects_file_target(sample_project: Path, config: ForgeConfig) -> None:
    with pytest.raises(ValidationError):
        scan_project(sample_project / "app.py", config)


def test_scan_respects_excluded_directories(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    (root / "node_modules").mkdir(parents=True)
    (root / "node_modules" / "lib.js").write_text("RSA ECDSA", encoding="utf-8")
    (root / "app.py").write_text("RSA", encoding="utf-8")
    report = scan_project(root, config)
    assert all("node_modules" not in finding.file for finding in report.findings)
    assert report.summary.files_scanned == 1


def test_scan_skips_oversized_files(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "huge.py").write_text("RSA " * 5000, encoding="utf-8")
    config = merge_overrides(ForgeConfig(), {"scan": {"max_file_size_bytes": 1024}})
    report = scan_project(root, config)
    assert report.summary.files_scanned == 0
    assert report.skipped
    assert any(
        "size" in skipped.reason.lower() or "large" in skipped.reason.lower()
        for skipped in report.skipped
    )


def test_scan_ignores_binary_files(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "blob.bin").write_bytes(b"\x00\x01\x02RSA\xff")
    report = scan_project(root, config)
    assert report.summary.files_scanned == 0
    assert any("binary" in skipped.reason for skipped in report.skipped)


def test_scan_evidence_is_redacted(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "leak.py").write_text("password = 'hunter2hunter2'\nRSA = 'legacy'\n", encoding="utf-8")
    report = scan_project(root, config)
    assert report.findings
    assert all("hunter2hunter2" not in finding.evidence for finding in report.findings)


def test_scan_is_deterministic(sample_project: Path, config: ForgeConfig) -> None:
    first = scan_project(sample_project, config)
    second = scan_project(sample_project, config)
    assert [finding.id for finding in first.findings] == [finding.id for finding in second.findings]
