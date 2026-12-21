"""Versioned, typed data models shared by every PQC-Forge subsystem.

These models are the stable interface between the engines, the persistence
layer, and the reporting layer. Report schema versions are independent of the
package version and are bumped only for breaking changes.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class AlgorithmFamily(str, Enum):
    """Cryptographic algorithm families recognized by PQC-Forge."""

    ML_KEM = "ml-kem"
    ML_DSA = "ml-dsa"
    SLH_DSA = "slh-dsa"
    RSA = "rsa"
    DSA = "dsa"
    ECDSA = "ecdsa"
    ECDH = "ecdh"
    X25519 = "x25519"
    X448 = "x448"
    DH = "dh"
    ED25519 = "ed25519"
    ED448 = "ed448"
    TLS = "tls"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    UNKNOWN = "unknown"


class AlgorithmClass(str, Enum):
    """Functional classification used by inventory and migration engines."""

    KEM = "kem"
    SIGNATURE = "signature"
    KEY_EXCHANGE = "key-exchange"
    PUBLIC_KEY_ENCRYPTION = "public-key-encryption"
    TLS_CONFIGURATION = "tls-configuration"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    UNKNOWN = "unknown"


class QuantumRisk(str, Enum):
    """Quantum exposure classification.

    ``VULNERABLE_SHOR`` means the primitive is broken by a cryptographically
    relevant quantum computer running Shor's algorithm. ``WEAKENED_GROVER``
    means symmetric security is reduced but can be compensated with larger
    keys. ``PQC`` means a standardized post-quantum primitive. ``UNKNOWN``
    means the scanner could not classify the reference.
    """

    VULNERABLE_SHOR = "vulnerable-shor"
    WEAKENED_GROVER = "weakened-grover"
    PQC = "pqc"
    NOT_QUANTUM_VULNERABLE = "not-quantum-vulnerable"
    UNKNOWN = "unknown"


class FindingContext(str, Enum):
    """Where a cryptographic reference was discovered."""

    SOURCE = "source"
    DEPENDENCY_MANIFEST = "dependency-manifest"
    CONFIGURATION = "configuration"
    INFRASTRUCTURE = "infrastructure"
    CONTAINER = "container"
    CI = "ci"
    UNKNOWN = "unknown"


class Operation(str, Enum):
    """Operations a provider may expose."""

    KEYGEN = "keygen"
    ENCAPSULATE = "encapsulate"
    DECAPSULATE = "decapsulate"
    SIGN = "sign"
    VERIFY = "verify"


class TestStatus(str, Enum):
    """Outcome of a single test case."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERROR = "error"
    UNSUPPORTED = "unsupported"


class ProviderIndependence(str, Enum):
    """How independent a producer/consumer provider pair is.

    ``independent`` means the implementations under test do not share the
    post-quantum primitive implementation. ``shared-backend`` means both sides
    ultimately use the same cryptographic library (for example OpenSSL through
    the ``cryptography`` bindings and the OpenSSL CLI). ``self`` means the same
    provider produced and consumed the artifact. ``unknown`` is used for
    providers whose implementation relationships cannot be established.
    """

    INDEPENDENT = "independent"
    SHARED_BACKEND = "shared-backend"
    SELF = "self"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    """Qualitative severity. The rubric is documented in docs/migration-guide.md."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Priority(str, Enum):
    """Migration priority derived from documented rules, not a numeric score."""

    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SensitivityLevel(str, Enum):
    """Qualitative data sensitivity classification for HNDL assessment."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    CRITICAL_BANKING = "critical-banking"


class HndlExposure(str, Enum):
    """Qualitative Harvest-Now, Decrypt-Later (HNDL) exposure level."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class Capability(_Model):
    """A concrete algorithm/parameter-set capability advertised by a provider."""

    algorithm: str
    family: AlgorithmFamily
    parameter_set: str
    operations: list[Operation]
    public_key_bytes: int | None = None
    private_key_bytes: int | None = None
    ciphertext_bytes: int | None = None
    signature_bytes: int | None = None
    seed_bytes: int | None = None
    notes: str | None = None


class ProviderInfo(_Model):
    """Result of dynamically probing a provider."""

    name: str
    version: str
    available: bool
    build_info: dict[str, str] = Field(default_factory=dict)
    capabilities: list[Capability] = Field(default_factory=list)
    error: str | None = None
    probed_at: str
    source: str = "builtin"


class ScanFinding(_Model):
    """One inventory observation with evidence and confidence."""

    id: str
    rule_id: str
    file: str
    line: int
    column: int = 1
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    context: FindingContext
    language: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str
    suppressed: bool = False
    suppression_reason: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class SkippedFile(_Model):
    path: str
    reason: str


class ScanSummary(_Model):
    files_scanned: int = 0
    files_skipped: int = 0
    findings_total: int = 0
    findings_active: int = 0
    findings_suppressed: int = 0
    by_algorithm: dict[str, int] = Field(default_factory=dict)
    by_family: dict[str, int] = Field(default_factory=dict)
    by_risk: dict[str, int] = Field(default_factory=dict)
    by_context: dict[str, int] = Field(default_factory=dict)
    by_confidence: dict[str, int] = Field(default_factory=dict)
    pqc_references: int = 0
    classical_references: int = 0
    hybrid_references: int = 0


class ScanReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["inventory"] = "inventory"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    target: str
    config: dict[str, Any]
    findings: list[ScanFinding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    skipped: list[SkippedFile] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class VectorProvenance(_Model):
    """Documented origin of a test-vector set."""

    name: str
    source: str
    url: str | None = None
    revision: str | None = None
    retrieved_at: str | None = None
    sha256: str | None = None
    license: str | None = None
    notes: str | None = None


class TestCaseResult(_Model):
    id: str
    name: str
    algorithm: str
    parameter_set: str
    operation: Operation | None = None
    status: TestStatus
    message: str = ""
    duration_ms: float = 0.0
    details: dict[str, Any] = Field(default_factory=dict)


class TestSummary(_Model):
    total: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    unsupported: int = 0
    duration_ms: float = 0.0


class KatReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["kat"] = "kat"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    provider: str
    algorithm: str
    parameter_sets: list[str]
    provenance: list[VectorProvenance] = Field(default_factory=list)
    results: list[TestCaseResult] = Field(default_factory=list)
    summary: TestSummary = Field(default_factory=TestSummary)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class FunctionalReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["functional"] = "functional"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    provider: str
    algorithm: str
    parameter_sets: list[str]
    results: list[TestCaseResult] = Field(default_factory=list)
    summary: TestSummary = Field(default_factory=TestSummary)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class InteropCell(_Model):
    algorithm: str
    parameter_set: str
    operation: str
    producer: str
    consumer: str
    status: TestStatus
    detail: str = ""
    duration_ms: float = 0.0
    independence: ProviderIndependence = ProviderIndependence.UNKNOWN
    independence_detail: str = ""


class InteropSummary(_Model):
    total: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    unsupported: int = 0
    errors: int = 0
    independent_passed: int = 0
    shared_backend_passed: int = 0
    self_passed: int = 0


class InteropReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["interop"] = "interop"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    providers: list[str]
    cells: list[InteropCell] = Field(default_factory=list)
    summary: InteropSummary = Field(default_factory=InteropSummary)
    independence: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class BenchmarkStats(_Model):
    count: int
    min: float
    max: float
    mean: float
    median: float
    stdev: float
    p90: float
    p95: float
    p99: float
    outliers_excluded: int = 0
    unit: str = "ms"


class BenchmarkResult(_Model):
    algorithm: str
    parameter_set: str
    provider: str
    operation: str
    stats: BenchmarkStats
    key_sizes: dict[str, int] = Field(default_factory=dict)
    peak_memory_bytes: int | None = None
    notes: str | None = None


class BenchmarkReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["benchmark"] = "benchmark"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    environment: dict[str, Any]
    configuration: dict[str, Any]
    results: list[BenchmarkResult] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class AdversarialCase(_Model):
    id: str
    name: str
    algorithm: str
    parameter_set: str
    operation: str
    input_class: str
    outcome: str
    accepted: bool
    message: str = ""
    duration_ms: float = 0.0
    artifact_sha256: str | None = None


class FuzzReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["fuzz"] = "fuzz"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    provider: str
    algorithm: str
    parameter_set: str
    engine: str
    seed: int
    iterations: int
    configuration: dict[str, Any]
    cases: list[AdversarialCase] = Field(default_factory=list)
    crashes: int = 0
    timeouts: int = 0
    findings: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class CertificateInfo(_Model):
    subject: str
    issuer: str
    serial_hex: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_algorithm: str
    public_key_bits: int | None = None
    san: list[str] = Field(default_factory=list)
    sha256_fingerprint: str


class TlsReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["tls"] = "tls"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    target: str
    port: int
    authorized: bool
    connected: bool
    tls_version: str | None = None
    cipher_suite: str | None = None
    key_exchange_group: str | None = None
    alpn_protocol: str | None = None
    certificate: CertificateInfo | None = None
    certificate_chain: list[CertificateInfo] = Field(default_factory=list)
    handshake_ms: float | None = None
    hybrid_negotiated: bool | None = None
    pqc_negotiated: bool | None = None
    classical_fallback: bool | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class MigrationFinding(_Model):
    id: str
    title: str
    category: str
    severity: Severity
    priority: Priority
    description: str
    recommendation: str
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: Confidence
    methodology_ref: str = "docs/migration-guide.md#rubric"


class HndlAssessment(_Model):
    """Explainable Harvest-Now, Decrypt-Later (HNDL) assessment for an asset group.

    Evaluates Mosca's inequality (``X + Y > Z``) where ``X`` is the required
    confidentiality lifetime, ``Y`` is the estimated migration duration, and
    ``Z`` is the policy-configured quantum arrival horizon (or ``None`` when
    unknown). No quantum arrival date is invented.
    """

    asset_id: str
    algorithm: str
    current_protection: str
    quantum_vulnerability: QuantumRisk
    data_sensitivity: SensitivityLevel | None = None
    confidentiality_lifetime_years: float | None = Field(default=None, ge=0.0)
    estimated_migration_years: float | None = Field(default=None, ge=0.0)
    quantum_arrival_years: float | None = Field(default=None, ge=0.0)
    quantum_arrival_source: Literal["unknown", "policy-configured"] = "unknown"
    mosca_sum_years: float | None = Field(default=None, ge=0.0)
    mosca_margin_years: float | None = None
    mosca_exceeded: bool | None = None
    hndl_exposure: HndlExposure = HndlExposure.UNKNOWN
    confidence: Confidence = Confidence.LOW
    evidence_refs: list[str] = Field(default_factory=list)
    rationale: str
    uncertainty_notes: list[str] = Field(default_factory=list)


class MigrationReport(_Model):
    schema_version: str = SCHEMA_VERSION
    report_type: Literal["migration"] = "migration"
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    target: str
    policy: dict[str, Any] = Field(default_factory=dict)
    inventory_summary: ScanSummary = Field(default_factory=ScanSummary)
    findings: list[MigrationFinding] = Field(default_factory=list)
    readiness: dict[str, Any] = Field(default_factory=dict)
    hndl_assessments: list[HndlAssessment] = Field(default_factory=list)
    hndl_summary: dict[str, Any] = Field(default_factory=dict)
    methodology: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ReportDocument(_Model):
    """Envelope used by the persistence layer for any report type."""

    schema_version: str = SCHEMA_VERSION
    report_type: str
    tool: dict[str, str]
    timestamp: str
    platform: dict[str, Any]
    payload: dict[str, Any]
