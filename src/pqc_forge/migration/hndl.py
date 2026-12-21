"""Explainable Harvest-Now, Decrypt-Later (HNDL) risk assessment model.

Evaluates Mosca's inequality:

    X + Y > Z

where:
- X = required confidentiality lifetime (years)
- Y = estimated migration duration (years)
- Z = policy-configured estimate for quantum-computer arrival (years), or None
  when unknown.

PQC-Forge never invents a quantum-computer arrival date and never presents
heuristic estimates as precise predictions.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..models import (
    Confidence,
    HndlAssessment,
    HndlExposure,
    MigrationFinding,
    Priority,
    QuantumRisk,
    ScanFinding,
    SensitivityLevel,
    Severity,
)
from .policies import MigrationPolicy

_SENSITIVITY_ORDER = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.RESTRICTED: 3,
    SensitivityLevel.CRITICAL_BANKING: 4,
}


def _group_confidence(findings: list[ScanFinding]) -> Confidence:
    if not findings:
        return Confidence.LOW
    high = sum(1 for item in findings if item.confidence >= 0.85)
    if high >= 3:
        return Confidence.HIGH
    if high >= 1 or len(findings) >= 3:
        return Confidence.MEDIUM
    return Confidence.LOW


def _resolve_confidentiality_lifetime(
    findings: list[ScanFinding], policy: MigrationPolicy
) -> tuple[float | None, str | None]:
    hndl = policy.hndl
    context_values: list[tuple[str, float]] = []
    for item in findings:
        ctx = item.context.value
        if ctx in hndl.context_lifetimes_years:
            context_values.append((ctx, hndl.context_lifetimes_years[ctx]))
    if context_values:
        ctx_name, max_years = max(context_values, key=lambda pair: pair[1])
        return max_years, f"policy context override ({ctx_name})"
    if hndl.confidentiality_lifetime_years is not None:
        return hndl.confidentiality_lifetime_years, "policy default"
    return None, None


def evaluate_mosca(
    *,
    quantum_risk: QuantumRisk,
    confidentiality_lifetime_years: float | None,
    estimated_migration_years: float | None,
    quantum_arrival_years: float | None,
    data_sensitivity: SensitivityLevel | None,
) -> tuple[float | None, float | None, bool | None, HndlExposure, str, list[str]]:
    """Evaluate Mosca's inequality qualitatively with explicit uncertainty."""
    uncertainty: list[str] = [
        "Inventory evidence is heuristic and does not prove whether detected primitives protect stored or intercepted traffic.",
    ]

    if quantum_risk is QuantumRisk.PQC or quantum_risk is QuantumRisk.NOT_QUANTUM_VULNERABLE:
        return (
            None,
            None,
            False,
            HndlExposure.NONE,
            "Algorithm is classified as post-quantum or not quantum-vulnerable under current assumptions.",
            uncertainty,
        )

    if quantum_risk is QuantumRisk.WEAKENED_GROVER:
        uncertainty.append(
            "Grover's algorithm provides at most a quadratic speedup; HNDL exposure depends on key length and protocol context."
        )
        return (
            None,
            None,
            None,
            HndlExposure.LOW,
            "Symmetric/hash primitive is weakened rather than broken by Shor's algorithm; verify sufficient key/digest size.",
            uncertainty,
        )

    if quantum_risk is QuantumRisk.UNKNOWN:
        uncertainty.append(
            "Algorithm quantum vulnerability could not be classified from static evidence."
        )
        return (
            None,
            None,
            None,
            HndlExposure.UNKNOWN,
            "Insufficient cryptographic classification to evaluate HNDL exposure.",
            uncertainty,
        )

    # QuantumRisk.VULNERABLE_SHOR
    x = confidentiality_lifetime_years
    y = estimated_migration_years
    z = quantum_arrival_years

    mosca_sum = (x + y) if (x is not None and y is not None) else None
    mosca_margin: float | None = None
    mosca_exceeded: bool | None = None

    if z is None:
        uncertainty.append(
            "Quantum arrival horizon (Z) is unknown/unconfigured; PQC-Forge does not invent a CRQC arrival date."
        )
    else:
        uncertainty.append(
            f"Z={z:.1f} years is a policy-configured planning assumption, not a scientific or cryptographic prediction."
        )

    if x is None or y is None:
        missing = []
        if x is None:
            missing.append("confidentiality lifetime (X)")
        if y is None:
            missing.append("estimated migration duration (Y)")
        uncertainty.append(f"Missing policy/asset estimate(s): {', '.join(missing)}.")

    if mosca_sum is not None and z is not None:
        mosca_margin = round(z - mosca_sum, 4)
        mosca_exceeded = mosca_sum > z
        if mosca_exceeded:
            exposure = HndlExposure.HIGH
            rationale = (
                f"Mosca's inequality is exceeded (X+Y = {mosca_sum:.1f}y > Z = {z:.1f}y) for a "
                "Shor-vulnerable primitive; data encrypted today may remain sensitive past the assumed horizon."
            )
        elif z == 0.0 or mosca_margin <= 0.0:
            exposure = HndlExposure.HIGH
            rationale = (
                f"Zero remaining margin under Mosca's inequality (X+Y = {mosca_sum:.1f}y, Z = {z:.1f}y) "
                "for a Shor-vulnerable primitive; no buffer remains before the assumed horizon."
            )
        elif mosca_margin <= 2.0:
            exposure = HndlExposure.MEDIUM
            rationale = (
                f"Mosca's inequality is within a narrow margin (X+Y = {mosca_sum:.1f}y vs Z = {z:.1f}y; "
                f"margin {mosca_margin:.1f}y) for a Shor-vulnerable primitive."
            )
        else:
            exposure = HndlExposure.LOW
            rationale = (
                f"Mosca's inequality is not exceeded under the configured assumption "
                f"(X+Y = {mosca_sum:.1f}y <= Z = {z:.1f}y; margin {mosca_margin:.1f}y)."
            )
        return mosca_sum, mosca_margin, mosca_exceeded, exposure, rationale, uncertainty

    if z == 0.0:
        return (
            mosca_sum,
            None,
            None,
            HndlExposure.HIGH,
            "Shor-vulnerable primitive evaluated against an immediate (Z=0.0y) quantum arrival assumption.",
            uncertainty,
        )

    # Z is unknown, or X/Y are incomplete: provide honest qualitative signal if sensitivity/X is high
    if (
        data_sensitivity is not None
        and _SENSITIVITY_ORDER[data_sensitivity] >= _SENSITIVITY_ORDER[SensitivityLevel.RESTRICTED]
    ):
        if x is not None and x >= 10.0:
            return (
                mosca_sum,
                None,
                None,
                HndlExposure.HIGH,
                f"Shor-vulnerable primitive protecting {data_sensitivity.value} data with {x:.1f}y confidentiality lifetime; Z is unknown.",
                uncertainty,
            )
        return (
            mosca_sum,
            None,
            None,
            HndlExposure.MEDIUM,
            f"Shor-vulnerable primitive with {data_sensitivity.value} sensitivity; Mosca inequality cannot be resolved without complete X, Y, and Z.",
            uncertainty,
        )

    return (
        mosca_sum,
        None,
        None,
        HndlExposure.UNKNOWN,
        "Shor-vulnerable primitive detected, but HNDL horizon cannot be evaluated without policy lifetime/migration estimates and Z.",
        uncertainty,
    )


def assess_hndl(
    active_findings: list[ScanFinding],
    policy: MigrationPolicy,
) -> tuple[list[HndlAssessment], list[MigrationFinding], dict[str, Any]]:
    """Produce per-algorithm HNDL assessments, migration findings, and summary."""
    grouped: dict[tuple[str, QuantumRisk], list[ScanFinding]] = defaultdict(list)
    for item in active_findings:
        grouped[(item.algorithm, item.quantum_risk)].append(item)

    assessments: list[HndlAssessment] = []
    hndl_findings: list[MigrationFinding] = []
    exposure_counts: dict[str, int] = {level.value: 0 for level in HndlExposure}

    for (algorithm, risk), evidence in sorted(grouped.items(), key=lambda entry: entry[0][0]):
        x_years, x_source = _resolve_confidentiality_lifetime(evidence, policy)
        y_years = policy.hndl.estimated_migration_years
        z_years = policy.hndl.quantum_arrival_estimate_years
        sensitivity = policy.hndl.data_sensitivity

        mosca_sum, mosca_margin, mosca_exceeded, exposure, rationale, uncertainty = evaluate_mosca(
            quantum_risk=risk,
            confidentiality_lifetime_years=x_years,
            estimated_migration_years=y_years,
            quantum_arrival_years=z_years,
            data_sensitivity=sensitivity,
        )
        if x_source:
            uncertainty.append(
                f"Confidentiality lifetime X={x_years:.1f}y sourced from {x_source}."
            )

        ordered_refs = [
            f.id
            for f in sorted(evidence, key=lambda item: (-item.confidence, item.file, item.line))[
                :25
            ]
        ]
        confidence = _group_confidence(evidence)
        asset_id = f"hndl-{algorithm.lower().replace(' ', '-')}-{risk.value}"
        assessment = HndlAssessment(
            asset_id=asset_id,
            algorithm=algorithm,
            current_protection=algorithm,
            quantum_vulnerability=risk,
            data_sensitivity=sensitivity,
            confidentiality_lifetime_years=x_years,
            estimated_migration_years=y_years,
            quantum_arrival_years=z_years,
            quantum_arrival_source="policy-configured" if z_years is not None else "unknown",
            mosca_sum_years=round(mosca_sum, 4) if mosca_sum is not None else None,
            mosca_margin_years=mosca_margin,
            mosca_exceeded=mosca_exceeded,
            hndl_exposure=exposure,
            confidence=confidence,
            evidence_refs=ordered_refs,
            rationale=rationale,
            uncertainty_notes=uncertainty,
        )
        assessments.append(assessment)
        exposure_counts[exposure.value] += 1

        if risk is QuantumRisk.VULNERABLE_SHOR and exposure is HndlExposure.HIGH:
            hndl_findings.append(
                MigrationFinding(
                    id=f"migration-hndl-high-{algorithm.lower().replace(' ', '-')}",
                    title=f"High HNDL exposure for {algorithm}",
                    category="hndl-risk",
                    severity=Severity.HIGH,
                    priority=Priority.P0,
                    description=rationale,
                    recommendation=(
                        "Prioritize hybrid or standardized post-quantum key establishment/encryption for "
                        "long-lived confidential data before migration timelines exceed the risk horizon."
                    ),
                    evidence_refs=ordered_refs,
                    confidence=confidence,
                    methodology_ref="docs/enterprise/HNDL_RISK_MODEL.md",
                )
            )
        elif risk is QuantumRisk.VULNERABLE_SHOR and exposure is HndlExposure.MEDIUM:
            hndl_findings.append(
                MigrationFinding(
                    id=f"migration-hndl-medium-{algorithm.lower().replace(' ', '-')}",
                    title=f"Moderate HNDL exposure for {algorithm}",
                    category="hndl-risk",
                    severity=Severity.MEDIUM,
                    priority=Priority.P1,
                    description=rationale,
                    recommendation=(
                        "Validate data retention lifetimes and begin staged migration planning for this "
                        "Shor-vulnerable primitive."
                    ),
                    evidence_refs=ordered_refs,
                    confidence=confidence,
                    methodology_ref="docs/enterprise/HNDL_RISK_MODEL.md",
                )
            )

    highest = HndlExposure.NONE.value
    for candidate in (
        HndlExposure.HIGH.value,
        HndlExposure.MEDIUM.value,
        HndlExposure.LOW.value,
        HndlExposure.UNKNOWN.value,
    ):
        if exposure_counts[candidate] > 0:
            highest = candidate
            break

    summary: dict[str, Any] = {
        "assessments_total": len(assessments),
        "by_exposure": exposure_counts,
        "highest_exposure": highest if assessments else HndlExposure.UNKNOWN.value,
        "quantum_arrival_configured": policy.hndl.quantum_arrival_estimate_years is not None,
        "note": "HNDL exposure is a qualitative Mosca-based planning signal, not a numeric risk score.",
    }
    return assessments, hndl_findings, summary
