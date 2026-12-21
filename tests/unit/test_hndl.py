"""Unit tests for the HNDL risk model and migration engine integration."""

from __future__ import annotations

from pathlib import Path

from pqc_forge.config import ForgeConfig
from pqc_forge.migration import HndlPolicyConfig, MigrationPolicy, assess_project, evaluate_mosca
from pqc_forge.models import (
    AlgorithmClass,
    AlgorithmFamily,
    Confidence,
    FindingContext,
    HndlExposure,
    MigrationReport,
    Priority,
    QuantumRisk,
    ScanFinding,
    ScanReport,
    ScanSummary,
    SensitivityLevel,
)


def _banking_scan(tmp_path: Path) -> ScanReport:
    return ScanReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target=str(tmp_path),
        config={},
        findings=[
            ScanFinding(
                id="bank-rsa-1",
                rule_id="classical.rsa.usage",
                file="payments/wire_transfer.py",
                line=15,
                algorithm="RSA",
                family=AlgorithmFamily.RSA,
                algorithm_class=AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
                quantum_risk=QuantumRisk.VULNERABLE_SHOR,
                context=FindingContext.SOURCE,
                language="python",
                confidence=0.95,
                evidence="RSA.generate(2048)",
            ),
            ScanFinding(
                id="bank-rsa-2",
                rule_id="classical.rsa.usage",
                file="payments/settlement.py",
                line=30,
                algorithm="RSA",
                family=AlgorithmFamily.RSA,
                algorithm_class=AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
                quantum_risk=QuantumRisk.VULNERABLE_SHOR,
                context=FindingContext.SOURCE,
                language="python",
                confidence=0.90,
                evidence="PKCS1_OAEP.new(rsa_key)",
            ),
            ScanFinding(
                id="bank-rsa-3",
                rule_id="classical.rsa.usage",
                file="payments/swift_export.py",
                line=44,
                algorithm="RSA",
                family=AlgorithmFamily.RSA,
                algorithm_class=AlgorithmClass.SIGNATURE,
                quantum_risk=QuantumRisk.VULNERABLE_SHOR,
                context=FindingContext.SOURCE,
                language="python",
                confidence=0.90,
                evidence="pkcs1_15.new(rsa_key)",
            ),
        ],
        summary=ScanSummary(
            files_scanned=3,
            findings_total=3,
            findings_active=3,
            classical_references=3,
        ),
    )


def test_mosca_exceeded_with_policy_configured_horizon() -> None:
    mosca_sum, margin, exceeded, exposure, rationale, notes = evaluate_mosca(
        quantum_risk=QuantumRisk.VULNERABLE_SHOR,
        confidentiality_lifetime_years=15.0,
        estimated_migration_years=3.0,
        quantum_arrival_years=10.0,
        data_sensitivity=SensitivityLevel.CRITICAL_BANKING,
    )
    assert mosca_sum == 18.0
    assert margin == -8.0
    assert exceeded is True
    assert exposure is HndlExposure.HIGH
    assert "X+Y" in rationale
    assert any("planning assumption" in note for note in notes)


def test_mosca_unknown_quantum_arrival_is_never_invented() -> None:
    mosca_sum, margin, exceeded, exposure, _rationale, notes = evaluate_mosca(
        quantum_risk=QuantumRisk.VULNERABLE_SHOR,
        confidentiality_lifetime_years=12.0,
        estimated_migration_years=2.0,
        quantum_arrival_years=None,
        data_sensitivity=SensitivityLevel.RESTRICTED,
    )
    assert mosca_sum == 14.0
    assert margin is None
    assert exceeded is None
    assert exposure is HndlExposure.HIGH
    assert any("unknown/unconfigured" in note for note in notes)


def test_migration_engine_integration_and_backward_compatibility(tmp_path: Path) -> None:
    policy_file = tmp_path / "banking-policy.toml"
    policy_file.write_text(
        "\n".join(
            [
                "schema_version = 1",
                'name = "banking-hndl"',
                "[hndl]",
                'data_sensitivity = "critical-banking"',
                "confidentiality_lifetime_years = 15.0",
                "estimated_migration_years = 3.0",
                "quantum_arrival_estimate_years = 10.0",
            ]
        ),
        encoding="utf-8",
    )
    scan = _banking_scan(tmp_path)
    report = assess_project(tmp_path, ForgeConfig(), policy_path=policy_file, report=scan)

    # Existing P0 classical finding is preserved.
    classical = [f for f in report.findings if f.id == "migration-classical-rsa"]
    assert len(classical) == 1
    assert classical[0].priority is Priority.P0

    # HNDL-aware finding and assessment added.
    hndl_findings = [f for f in report.findings if f.category == "hndl-risk"]
    assert len(hndl_findings) == 1
    assert hndl_findings[0].priority is Priority.P0
    assert len(report.hndl_assessments) == 1
    assert report.hndl_assessments[0].confidence is Confidence.HIGH
    assert report.hndl_assessments[0].mosca_exceeded is True
    assert report.hndl_summary["highest_exposure"] == "high"

    # Backward compatibility: legacy MigrationReport JSON without hndl fields still validates.
    legacy_payload = {
        "schema_version": "1.0",
        "report_type": "migration",
        "tool": {"name": "pqc-forge", "version": "0.1.0"},
        "timestamp": "2026-12-05T00:00:00+00:00",
        "platform": {"os": "Linux"},
        "target": str(tmp_path),
    }
    validated = MigrationReport.model_validate(legacy_payload)
    assert validated.hndl_assessments == []
    assert validated.hndl_summary == {}


def test_default_policy_keeps_hndl_unknown_when_no_lifetimes() -> None:
    policy = MigrationPolicy(hndl=HndlPolicyConfig())
    assert policy.hndl.quantum_arrival_estimate_years is None


def test_mosca_boundary_conditions() -> None:
    # F-04: Z=0.0, X=0.0, Y=0.0 for Shor-vulnerable -> HIGH (zero margin / immediate horizon)
    mosca_sum, margin, exceeded, exposure, _rationale, _notes = evaluate_mosca(
        quantum_risk=QuantumRisk.VULNERABLE_SHOR,
        confidentiality_lifetime_years=0.0,
        estimated_migration_years=0.0,
        quantum_arrival_years=0.0,
        data_sensitivity=SensitivityLevel.CRITICAL_BANKING,
    )
    assert mosca_sum == 0.0
    assert margin == 0.0
    assert exceeded is False
    assert exposure is HndlExposure.HIGH

    # Exact equality X + Y == Z with positive Z -> HIGH (zero safety margin)
    mosca_sum2, margin2, exceeded2, exposure2, _r2, _n2 = evaluate_mosca(
        quantum_risk=QuantumRisk.VULNERABLE_SHOR,
        confidentiality_lifetime_years=7.0,
        estimated_migration_years=3.0,
        quantum_arrival_years=10.0,
        data_sensitivity=SensitivityLevel.CONFIDENTIAL,
    )
    assert mosca_sum2 == 10.0
    assert margin2 == 0.0
    assert exceeded2 is False
    assert exposure2 is HndlExposure.HIGH

    # Z=0.0 with missing X/Y for Shor-vulnerable -> HIGH
    _, _, _, exposure3, _, _ = evaluate_mosca(
        quantum_risk=QuantumRisk.VULNERABLE_SHOR,
        confidentiality_lifetime_years=None,
        estimated_migration_years=None,
        quantum_arrival_years=0.0,
        data_sensitivity=None,
    )
    assert exposure3 is HndlExposure.HIGH

    # PQC primitive remains NONE even when Z=0.0
    _, _, exceeded_pqc, exposure_pqc, _, _ = evaluate_mosca(
        quantum_risk=QuantumRisk.PQC,
        confidentiality_lifetime_years=15.0,
        estimated_migration_years=3.0,
        quantum_arrival_years=0.0,
        data_sensitivity=SensitivityLevel.CRITICAL_BANKING,
    )
    assert exceeded_pqc is False
    assert exposure_pqc is HndlExposure.NONE
