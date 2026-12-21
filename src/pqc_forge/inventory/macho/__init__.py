"""Static Mach-O and FAT binary cryptographic discovery engine."""

from __future__ import annotations

from .analyzer import analyze_macho_bytes, analyze_macho_file_if_macho
from .models import (
    MachoDetection,
    MachoDiagnostic,
    MachoDylibRecord,
    MachoScanResult,
    MachoSliceHeader,
    MachoSymbolRecord,
    MachoSymbolSpec,
)
from .parser import (
    FAT_CIGAM_64_LE,
    FAT_CIGAM_LE,
    FAT_MAGIC_64_BE,
    FAT_MAGIC_BE,
    MACHO_FAT_MAGICS,
    MACHO_THIN_MAGICS,
    MH_CIGAM_64_LE,
    MH_CIGAM_LE,
    MH_MAGIC_64_BE,
    MH_MAGIC_BE,
    parse_macho_bytes,
)

__all__ = [
    "FAT_CIGAM_64_LE",
    "FAT_CIGAM_LE",
    "FAT_MAGIC_64_BE",
    "FAT_MAGIC_BE",
    "MACHO_FAT_MAGICS",
    "MACHO_THIN_MAGICS",
    "MH_CIGAM_64_LE",
    "MH_CIGAM_LE",
    "MH_MAGIC_64_BE",
    "MH_MAGIC_BE",
    "MachoDetection",
    "MachoDiagnostic",
    "MachoDylibRecord",
    "MachoScanResult",
    "MachoSliceHeader",
    "MachoSymbolRecord",
    "MachoSymbolSpec",
    "analyze_macho_bytes",
    "analyze_macho_file_if_macho",
    "parse_macho_bytes",
]
