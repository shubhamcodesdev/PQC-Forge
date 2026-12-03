"""Policy gates for CI/CD integration.

Gates convert qualitative report findings into a deterministic pass/fail signal
using an explicit threshold. They are not risk scores and do not add new
security claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..models import MigrationReport, ScanReport, Severity

GateLevel = Literal["none", "info", "low", "medium", "high", "critical"]

_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True, slots=True)
class GateResult:
    passed: bool
    threshold: str
    reason: str
    counts: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "threshold": self.threshold,
            "reason": self.reason,
            "counts": self.counts,
        }


def _meets_threshold(level: str, threshold: str) -> bool:
    if threshold == "none":
        return False
    return _ORDER.get(level, 0) >= _ORDER.get(threshold, 4)


def evaluate_scan_gate(
    report: ScanReport,
    *,
    fail_on: GateLevel = "none",
    fail_on_pqc_missing: bool = False,
) -> GateResult:
    """Evaluate an inventory report against a CI gate."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in report.findings:
        if finding.suppressed:
            continue
        if finding.quantum_risk.value == "vulnerable-shor":
            level = "high"
        elif finding.quantum_risk.value == "unknown":
            level = "medium"
        elif finding.quantum_risk.value == "weakened-grover":
            level = "low"
        else:
            level = "info"
        counts[level] += 1
    if (
        fail_on_pqc_missing
        and report.summary.pqc_references == 0
        and report.summary.classical_references > 0
    ):
        return GateResult(
            passed=False,
            threshold=fail_on,
            reason="no post-quantum references were found while classical references exist",
            counts=counts,
        )
    for level in ("critical", "high", "medium", "low", "info"):
        if counts[level] and _meets_threshold(level, fail_on):
            return GateResult(
                passed=False,
                threshold=fail_on,
                reason=f"{counts[level]} {level}-level finding(s) meet or exceed the gate",
                counts=counts,
            )
    return GateResult(
        passed=True,
        threshold=fail_on,
        reason="no active finding meets the configured gate",
        counts=counts,
    )


def evaluate_migration_gate(
    report: MigrationReport,
    *,
    fail_on: GateLevel = "none",
) -> GateResult:
    """Evaluate a migration report against a CI gate."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in report.findings:
        counts[finding.severity.value] += 1
    for level in ("critical", "high", "medium", "low", "info"):
        if counts[level] and _meets_threshold(level, fail_on):
            return GateResult(
                passed=False,
                threshold=fail_on,
                reason=f"{counts[level]} {level}-severity migration finding(s) meet or exceed the gate",
                counts=counts,
            )
    return GateResult(
        passed=True,
        threshold=fail_on,
        reason="no migration finding meets the configured gate",
        counts=counts,
    )


def severity_from_string(value: str) -> Severity:
    try:
        return Severity(value.lower())
    except ValueError as exc:
        raise ValueError(f"unknown severity: {value}") from exc
