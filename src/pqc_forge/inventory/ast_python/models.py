"""Typed data structures for Python AST cryptographic discovery."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk


@dataclass(frozen=True, slots=True)
class ApiSpec:
    """Metadata for a known Python cryptographic API symbol."""

    symbol: str
    library: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    primitive: str | None = None
    confidence: float = 0.95
    rule_id: str = ""
    is_hybrid: bool = False


@dataclass(frozen=True, slots=True)
class AstDetection:
    """A single confirmed or uncertain cryptographic API call found via AST."""

    rule_id: str
    line: int
    column: int
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    resolved_symbol: str
    library: str
    confidence: float
    evidence: str
    primitive: str | None = None
    uncertainty: str | None = None
    is_hybrid: bool = False


@dataclass(frozen=True, slots=True)
class AstDiagnostic:
    """Non-fatal diagnostic emitted during AST parsing or analysis."""

    path: str
    kind: str
    message: str
    line: int | None = None


@dataclass(slots=True)
class AstScanResult:
    """Complete AST analysis result for a single Python source file."""

    detections: list[AstDetection] = field(default_factory=list)
    diagnostics: list[AstDiagnostic] = field(default_factory=list)
