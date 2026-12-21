"""Typed data structures for static ELF binary cryptographic discovery."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk


@dataclass(frozen=True, slots=True)
class ElfHeaderInfo:
    """Normalized ELF header metadata."""

    elf_class: str  # "ELF32" | "ELF64"
    endianness: str  # "little" | "big"
    elf_type: str  # "ET_REL" | "ET_EXEC" | "ET_DYN" | "ET_CORE" | "UNKNOWN(...)"
    machine: str  # "x86_64" | "x86" | "AArch64" | ...
    stripped: bool
    has_dynsym: bool
    has_symtab: bool


@dataclass(frozen=True, slots=True)
class ElfSymbolRecord:
    """A single symbol entry extracted from ``.dynsym`` or ``.symtab``."""

    name: str
    section: str  # ".dynsym" | ".symtab"
    file_offset: int
    imported: bool


@dataclass(frozen=True, slots=True)
class ElfSymbolSpec:
    """Conservative cryptographic classification for an ELF symbol."""

    pattern: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    library_hint: str | None = None
    primitive: str | None = None
    confidence: float = 0.85
    rule_id: str = ""
    uncertainty: str | None = None


@dataclass(frozen=True, slots=True)
class ElfDetection:
    """A cryptographic finding extracted from an ELF binary."""

    rule_id: str
    algorithm: str
    family: AlgorithmFamily
    algorithm_class: AlgorithmClass
    quantum_risk: QuantumRisk
    operation: str
    evidence_kind: str  # "symbol" | "linked-library" | "generic-symbol"
    symbol_name: str
    section: str
    file_offset: int | None
    library: str | None
    confidence: float
    evidence: str
    header: ElfHeaderInfo
    primitive: str | None = None
    uncertainty: str | None = None


@dataclass(frozen=True, slots=True)
class ElfDiagnostic:
    """Non-fatal diagnostic emitted during ELF parsing."""

    path: str
    kind: str
    message: str


@dataclass(slots=True)
class ElfScanResult:
    """Complete static ELF inspection result for one binary file."""

    header: ElfHeaderInfo | None = None
    needed_libraries: list[str] = field(default_factory=list)
    symbols: list[ElfSymbolRecord] = field(default_factory=list)
    detections: list[ElfDetection] = field(default_factory=list)
    diagnostics: list[ElfDiagnostic] = field(default_factory=list)
