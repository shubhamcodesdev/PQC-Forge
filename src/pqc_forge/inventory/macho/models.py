"""Typed data structures for static Mach-O and FAT binary cryptographic discovery."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk


@dataclass(frozen=True, slots=True)
class MachoSliceHeader:
    """Normalized Mach-O header metadata for a single architecture slice."""

    macho_format: str  # "Mach-O 32" | "Mach-O 64"
    endianness: str  # "little" | "big"
    cpu_type: str  # "x86" | "x86_64" | "ARM" | "ARM64" | ...
    cpu_subtype: int
    file_type: str  # "MH_EXECUTE" | "MH_DYLIB" | ...
    slice_offset: int
    slice_size: int
    stripped: bool
    has_symtab: bool
    has_dysymtab: bool
    id_dylib: str | None = None


@dataclass(frozen=True, slots=True)
class MachoDylibRecord:
    """A dylib dependency loaded via ``LC_LOAD_*`` / ``LC_REEXPORT_DYLIB``."""

    path: str
    command: str  # "LC_LOAD_DYLIB" | "LC_LOAD_WEAK_DYLIB" | ...
    slice_arch: str
    slice_offset: int
    file_offset: int


@dataclass(frozen=True, slots=True)
class MachoSymbolRecord:
    """A symbol entry extracted from ``LC_SYMTAB``."""

    name: str
    imported: bool
    exported: bool
    slice_arch: str
    slice_offset: int
    file_offset: int


@dataclass(frozen=True, slots=True)
class MachoSymbolSpec:
    """Conservative cryptographic classification for a Mach-O symbol."""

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
class MachoDetection:
    """A cryptographic finding extracted from a Mach-O binary."""

    rule_id: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    evidence_kind: str  # "symbol" | "linked-dylib" | "generic-api"
    symbol_name: str
    slice_arch: str
    slice_offset: int
    file_offset: int | None
    library: str | None
    confidence: float
    evidence: str
    header: MachoSliceHeader
    primitive: str | None = None
    uncertainty: str | None = None


@dataclass(frozen=True, slots=True)
class MachoDiagnostic:
    """Non-fatal diagnostic emitted during Mach-O / FAT parsing."""

    path: str
    kind: str
    message: str


@dataclass(slots=True)
class MachoScanResult:
    """Complete static Mach-O inspection result for one binary file."""

    is_fat: bool = False
    slices: list[MachoSliceHeader] = field(default_factory=list)
    dylibs: list[MachoDylibRecord] = field(default_factory=list)
    symbols: list[MachoSymbolRecord] = field(default_factory=list)
    detections: list[MachoDetection] = field(default_factory=list)
    diagnostics: list[MachoDiagnostic] = field(default_factory=list)
