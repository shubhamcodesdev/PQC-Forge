"""Evidence-based migration assessment.

The assessor consumes inventory evidence and organizational policy. It does not
invent a numeric risk score. Severity and priority come from a documented
rubric, and every finding points back to inventory evidence.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from ..config import ForgeConfig
from ..inventory import scan_project
from ..logging import get_logger
from ..models import (
    Confidence,
    FindingContext,
    MigrationFinding,
    MigrationReport,
    Priority,
    QuantumRisk,
    ScanFinding,
    ScanReport,
    Severity,
)
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from .hndl import assess_hndl
from .policies import MigrationPolicy, load_policy, policy_summary

log = get_logger("migration.assessor")

CLASSICAL_FAMILIES = {
    "rsa",
    "dsa",
    "ecdsa",
    "ecdh",
    "x25519",
    "x448",
    "dh",
    "ed25519",
    "ed448",
}
PQC_FAMILIES = {"ml-kem", "ml-dsa", "slh-dsa"}


def _confidence(findings: list[ScanFinding]) -> Confidence:
    if not findings:
        return Confidence.LOW
    high = sum(1 for finding in findings if finding.confidence >= 0.85)
    if high >= 3:
        return Confidence.HIGH
    if high >= 1 or len(findings) >= 3:
        return Confidence.MEDIUM
    return Confidence.LOW


def _refs(findings: list[ScanFinding], limit: int = 25) -> list[str]:
    ordered = sorted(
        findings, key=lambda finding: (-finding.confidence, finding.file, finding.line)
    )
    return [finding.id for finding in ordered[:limit]]


def _severity(policy: MigrationPolicy, key: str, default: Severity) -> Severity:
    override = policy.severity_overrides.get(key)
    return Severity(override) if override else default


def _priority(policy: MigrationPolicy, key: str, default: Priority) -> Priority:
    override = policy.priority_overrides.get(key)
    return Priority(override) if override else default


def _active(report: ScanReport, policy: MigrationPolicy) -> list[ScanFinding]:
    ignored = {context.strip().lower() for context in policy.ignore_contexts}
    return [
        finding
        for finding in report.findings
        if not finding.suppressed
        and finding.confidence >= policy.minimum_confidence
        and finding.context.value not in ignored
    ]


def _classical_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    grouped: dict[str, list[ScanFinding]] = defaultdict(list)
    for finding in _active(report, policy):
        if (
            finding.family.value in CLASSICAL_FAMILIES
            and finding.quantum_risk is QuantumRisk.VULNERABLE_SHOR
        ):
            grouped[finding.algorithm].append(finding)
    for algorithm, evidence in sorted(grouped.items()):
        contexts = sorted({item.context.value for item in evidence})
        families = {item.family.value for item in evidence}
        is_protocol = "tls" in families
        category = "protocol-configuration" if is_protocol else "public-key-cryptography"
        default_severity = Severity.HIGH
        default_priority = (
            Priority.P0
            if not is_protocol
            and contexts
            and set(contexts) & {"source", "configuration", "infrastructure"}
            else Priority.P1
        )
        findings.append(
            MigrationFinding(
                id=f"migration-classical-{algorithm.lower().replace(' ', '-')}",
                title=f"Classical {algorithm} usage detected",
                category=category,
                severity=_severity(policy, algorithm.lower(), default_severity),
                priority=_priority(policy, algorithm.lower(), default_priority),
                description=(
                    f"{len(evidence)} inventory observation(s) reference {algorithm} across "
                    f"context(s): {', '.join(contexts)}. These public-key constructions are "
                    "vulnerable to a cryptographically relevant quantum computer running Shor's algorithm."
                ),
                recommendation=(
                    "Identify the owning system and data lifetime, then plan migration to a standardized "
                    "post-quantum or hybrid construction (for example ML-KEM for key establishment and "
                    "ML-DSA or SLH-DSA for signatures). Validate protocol and library support before rollout."
                ),
                evidence_refs=_refs(evidence),
                confidence=_confidence(evidence),
            )
        )
    return findings


def _tls_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    deprecated = [
        finding
        for finding in _active(report, policy)
        if finding.rule_id == "tls.deprecated-version"
    ]
    if deprecated:
        findings.append(
            MigrationFinding(
                id="migration-tls-deprecated",
                title="Deprecated TLS or SSL protocol version configured",
                category="protocol-configuration",
                severity=_severity(policy, "tls-deprecated", Severity.HIGH),
                priority=_priority(policy, "tls-deprecated", Priority.P1),
                description=(
                    f"{len(deprecated)} configuration reference(s) mention TLS 1.0/1.1 or SSLv2/3. "
                    "Deprecated protocol versions also limit access to modern hybrid key exchange."
                ),
                recommendation=(
                    "Require TLS 1.3 where possible and TLS 1.2 as a documented minimum. Inventory "
                    "clients and servers that cannot negotiate TLS 1.3 before removing legacy versions."
                ),
                evidence_refs=_refs(deprecated),
                confidence=_confidence(deprecated),
            )
        )
    classical_ciphers = [
        finding
        for finding in _active(report, policy)
        if finding.rule_id in {"tls.classical-cipher", "classical.ecdh.tls", "classical.dh.tls"}
    ]
    if classical_ciphers:
        findings.append(
            MigrationFinding(
                id="migration-tls-classical-kex",
                title="Classical TLS key-exchange configuration detected",
                category="protocol-configuration",
                severity=_severity(policy, "tls-classical-kex", Severity.HIGH),
                priority=_priority(policy, "tls-classical-kex", Priority.P1),
                description=(
                    f"{len(classical_ciphers)} TLS cipher or key-exchange reference(s) use classical "
                    "ECDHE, DHE, or RSA key establishment."
                ),
                recommendation=(
                    "Evaluate TLS 1.3 hybrid groups such as X25519MLKEM768 where supported. Verify the "
                    "actually negotiated group rather than relying on advertised capability."
                ),
                evidence_refs=_refs(classical_ciphers),
                confidence=_confidence(classical_ciphers),
            )
        )
    return findings


def _adoption_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    active = _active(report, policy)
    pqc = [finding for finding in active if finding.family.value in PQC_FAMILIES]
    hybrid = [finding for finding in active if finding.metadata.get("hybrid") == "true"]
    findings: list[MigrationFinding] = []
    if pqc:
        findings.append(
            MigrationFinding(
                id="migration-pqc-references",
                title="Post-quantum algorithm references detected",
                category="pqc-adoption",
                severity=Severity.INFO,
                priority=Priority.P3,
                description=(
                    f"{len(pqc)} reference(s) mention ML-KEM, ML-DSA, SLH-DSA, or a pre-standardization "
                    "name. References do not prove correct configuration or actual negotiation."
                ),
                recommendation=(
                    "Verify parameter sets, library versions, key formats, protocol negotiation, and "
                    "interoperability. Prefer standardized names and validated provider builds."
                ),
                evidence_refs=_refs(pqc),
                confidence=_confidence(pqc),
            )
        )
    else:
        findings.append(
            MigrationFinding(
                id="migration-no-pqc-references",
                title="No post-quantum algorithm references detected",
                category="pqc-adoption",
                severity=_severity(policy, "no-pqc", Severity.MEDIUM),
                priority=_priority(policy, "no-pqc", Priority.P2),
                description=(
                    "The inventory did not find ML-KEM, ML-DSA, SLH-DSA, or hybrid references. "
                    "This may reflect a genuine gap, an unsupported file type, or cryptography hidden "
                    "behind generated code or dynamic dispatch."
                ),
                recommendation=(
                    "Confirm the result with source owners and dependency analysis. Prioritize "
                    "key-establishment migration for long-lived data."
                ),
                evidence_refs=[],
                confidence=Confidence.LOW,
            )
        )
    if hybrid:
        findings.append(
            MigrationFinding(
                id="migration-hybrid-references",
                title="Hybrid post-quantum references detected",
                category="pqc-adoption",
                severity=Severity.INFO,
                priority=Priority.P3,
                description=(
                    f"{len(hybrid)} reference(s) mention a hybrid group such as X25519MLKEM768. "
                    "Hybrid support is not evidence that the observed connection negotiated it."
                ),
                recommendation=(
                    "Inspect actual TLS negotiation, record the negotiated group, and retain a "
                    "classical fallback only where the risk is understood."
                ),
                evidence_refs=_refs(hybrid),
                confidence=_confidence(hybrid),
            )
        )
    return findings


def _dependency_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    dependencies = [
        finding
        for finding in _active(report, policy)
        if finding.context is FindingContext.DEPENDENCY_MANIFEST
    ]
    if not dependencies:
        return []
    return [
        MigrationFinding(
            id="migration-dependency-review",
            title="Cryptographic dependency support requires review",
            category="dependency-readiness",
            severity=_severity(policy, "dependency-review", Severity.MEDIUM),
            priority=_priority(policy, "dependency-review", Priority.P2),
            description=(
                f"{len(dependencies)} dependency reference(s) provide or select asymmetric "
                "cryptography. The inventory does not resolve installed versions or PQC support."
            ),
            recommendation=(
                "Pin and inventory dependency versions, confirm which provider implements each "
                "primitive, and verify post-quantum support in the exact build used in production."
            ),
            evidence_refs=_refs(dependencies),
            confidence=_confidence(dependencies),
        )
    ]


def _key_management_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    key_material = [
        finding
        for finding in _active(report, policy)
        if finding.rule_id in {"classical.rsa.ssh", "classical.dsa.ssh"}
        or "PRIVATE KEY" in finding.evidence
    ]
    if not key_material:
        return []
    return [
        MigrationFinding(
            id="migration-key-management",
            title="Long-lived classical key material or key formats referenced",
            category="key-management",
            severity=_severity(policy, "key-management", Severity.MEDIUM),
            priority=_priority(policy, "key-management", Priority.P2),
            description=(
                f"{len(key_material)} reference(s) mention classical private-key formats or SSH key "
                "algorithms. Key rotation and certificate lifecycle must be planned alongside algorithm migration."
            ),
            recommendation=(
                "Inventory certificate authorities, trust stores, HSMs, and key lifetimes. Plan "
                "dual-signing or hybrid certificate strategies and test revocation and rotation procedures."
            ),
            evidence_refs=_refs(key_material),
            confidence=_confidence(key_material),
        )
    ]


def _policy_findings(report: ScanReport, policy: MigrationPolicy) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    active = _active(report, policy)
    by_algorithm = {finding.algorithm.lower() for finding in active}
    for algorithm in policy.forbidden_algorithms:
        matching = [
            finding
            for finding in active
            if algorithm in finding.algorithm.lower() or algorithm == finding.family.value
        ]
        if matching:
            findings.append(
                MigrationFinding(
                    id=f"migration-policy-forbidden-{algorithm}",
                    title=f"Policy-forbidden algorithm detected: {algorithm}",
                    category="policy",
                    severity=Severity.HIGH,
                    priority=Priority.P0,
                    description=(
                        f"Organizational policy forbids {algorithm}, but {len(matching)} inventory "
                        "observation(s) reference it."
                    ),
                    recommendation=(
                        "Treat this as a policy exception requiring an owner, compensating controls, "
                        "and a dated remediation plan."
                    ),
                    evidence_refs=_refs(matching),
                    confidence=_confidence(matching),
                )
            )
    for algorithm in policy.required_algorithms:
        if algorithm not in by_algorithm:
            findings.append(
                MigrationFinding(
                    id=f"migration-policy-required-{algorithm}",
                    title=f"Policy-required algorithm not detected: {algorithm}",
                    category="policy",
                    severity=Severity.MEDIUM,
                    priority=Priority.P2,
                    description=(
                        f"Organizational policy requires evidence of {algorithm}, but the inventory "
                        "did not observe it."
                    ),
                    recommendation=(
                        "Confirm whether the requirement applies to this repository and whether the "
                        "implementation is hidden from static inspection."
                    ),
                    evidence_refs=[],
                    confidence=Confidence.LOW,
                )
            )
    if policy.require_pqc_for_public_key:
        classical = [finding for finding in active if finding.family.value in CLASSICAL_FAMILIES]
        if classical:
            findings.append(
                MigrationFinding(
                    id="migration-policy-requires-pqc",
                    title="Policy requires post-quantum protection for public-key operations",
                    category="policy",
                    severity=Severity.HIGH,
                    priority=Priority.P0,
                    description=(
                        f"Policy requires PQC for public-key operations, but {len(classical)} classical "
                        "public-key observation(s) were found."
                    ),
                    recommendation=(
                        "Migrate or document an approved exception. Validate the actual algorithm and "
                        "parameter set in the deployed path."
                    ),
                    evidence_refs=_refs(classical),
                    confidence=_confidence(classical),
                )
            )
    return findings


def assess_project(
    target: str | Path,
    config: ForgeConfig,
    *,
    policy_path: Path | None = None,
    report: ScanReport | None = None,
) -> MigrationReport:
    """Assess a project using inventory evidence and a migration policy."""
    scan_report = report or scan_project(target, config)
    policy = load_policy(policy_path or config.migration.policy_file)
    findings: list[MigrationFinding] = []
    findings.extend(_classical_findings(scan_report, policy))
    findings.extend(_tls_findings(scan_report, policy))
    findings.extend(_adoption_findings(scan_report, policy))
    findings.extend(_dependency_findings(scan_report, policy))
    findings.extend(_key_management_findings(scan_report, policy))
    findings.extend(_policy_findings(scan_report, policy))
    active_findings = _active(scan_report, policy)
    hndl_assessments, hndl_findings, hndl_summary = assess_hndl(active_findings, policy)
    findings.extend(hndl_findings)
    findings.sort(key=lambda finding: (finding.priority.value, finding.severity.value, finding.id))
    readiness = _readiness(scan_report, findings)
    return MigrationReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        target=str(Path(target).expanduser().resolve()),
        policy=policy_summary(policy),
        inventory_summary=scan_report.summary,
        findings=findings,
        readiness=readiness,
        hndl_assessments=hndl_assessments,
        hndl_summary=hndl_summary,
        methodology=methodology(),
        limitations=migration_limitations(),
    )


def _readiness(report: ScanReport, findings: list[MigrationFinding]) -> dict[str, object]:
    summary = report.summary
    if summary.files_scanned == 0:
        level = "unknown"
        rationale = "No files were scanned, so no readiness conclusion is possible."
    elif summary.pqc_references == 0 and summary.hybrid_references == 0:
        level = "not-started"
        rationale = "No post-quantum or hybrid references were observed in scanned files."
    elif summary.hybrid_references == 0:
        level = "early"
        rationale = "Post-quantum references were observed, but no hybrid deployment references."
    elif summary.classical_references > 0:
        level = "in-progress"
        rationale = "Hybrid references coexist with classical references; migration is incomplete."
    else:
        level = "advanced-signals"
        rationale = "Hybrid references were observed without classical references in scanned files."
    counts = {
        "files_scanned": summary.files_scanned,
        "classical_references": summary.classical_references,
        "pqc_references": summary.pqc_references,
        "hybrid_references": summary.hybrid_references,
        "migration_findings": len(findings),
    }
    return {
        "level": level,
        "rationale": rationale,
        "counts": counts,
        "note": "Readiness is a qualitative signal from heuristic inventory evidence, not a risk score or assurance statement.",
    }


def methodology() -> list[str]:
    return [
        "Findings are derived from heuristic inventory observations; no data-flow, reachability, or runtime analysis is performed.",
        "Severity rubric: high = observed classical public-key algorithm or vulnerable protocol configuration; medium = dependency/key-management review or missing PQC evidence; low = generic reference requiring review; info = PQC or hybrid reference.",
        "Priority rubric: P0 = policy violation or high-severity key-establishment/signature observation in source/configuration; P1 = high-severity protocol or configuration evidence; P2 = medium review item; P3 = informational.",
        "Confidence reflects evidence volume and heuristic confidence, not exploitability: high requires at least three high-confidence observations.",
        "No numeric risk score is calculated. Counts and qualitative levels are reported instead.",
        "Absence of evidence is not evidence of absence; confirm results with source owners and runtime analysis.",
    ]


def migration_limitations() -> list[str]:
    return [
        "Migration findings inherit every limitation of the heuristic inventory scanner.",
        "The assessor cannot determine whether a detected primitive is reachable, enabled, or used for long-lived data.",
        "Policy evaluation is a documentation and prioritization aid, not an audit opinion or certification.",
        "Dependency readiness is not resolved to installed versions or provider capabilities.",
        "TLS findings describe configuration references, not observed negotiated groups.",
        "Recommendations must be validated against the organization's threat model and compliance obligations.",
    ]
