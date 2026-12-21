"""Typed data structures for static PE binary cryptographic discovery."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk


@dataclass(frozen=True, slots=True)
class PeHeaderInfo:
    """Normalized PE/COFF header metadata."""

    pe_format: str  # "PE32" | "PE32+"
    machine: str  # "x86" | "x64" | "ARM64" | "UNKNOWN(...)"
    pe_type: str  # "EXE" | "DLL"
    stripped: bool
    has_imports: bool
    has_delay_imports: bool
    has_exports: bool
    pdb_path: str | None = None


@dataclass(frozen=True, slots=True)
class PeSymbolRecord:
    """A single imported, delay-imported, or exported symbol from a PE binary."""

    name: str
    source: str  # "import" | "delay-import" | "export"
    dll_name: str | None
    file_offset: int | None
    ordinal: int | None = None


@dataclass(frozen=True, slots=True)
class PeSymbolSpec:
    """Conservative cryptographic classification for a PE API/symbol."""

    pattern: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    library_hint: str | None = None
    primitive: str | None = None
    confidence: float = 0.80
    rule_id: str = ""
    uncertainty: str | None = None


@dataclass(frozen=True, slots=True)
class PeDetection:
    """A cryptographic finding extracted from a PE binary."""

    rule_id: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    evidence_kind: str  # "import" | "delay-import" | "export" | "linked-dll" | "generic-api"
    symbol_name: str
    source: str
    file_offset: int | None
    dll_name: str | None
    library: str | None
    confidence: float
    evidence: str
    header: PeHeaderInfo
    primitive: str | None = None
    uncertainty: str | None = None


@dataclass(frozen=True, slots=True)
class PeDiagnostic:
    """Non-fatal diagnostic emitted during PE parsing."""

    path: str
    kind: str
    message: str


@dataclass(slots=True)
class PeScanResult:
    """Complete static PE inspection result for one binary file."""

    header: PeHeaderInfo | None = None
    imported_dlls: list[str] = field(default_factory=list)
    symbols: list[PeSymbolRecord] = field(default_factory=list)
    detections: list[PeDetection] = field(default_factory=list)
    diagnostics: list[PeDiagnostic] = field(default_factory=list)
