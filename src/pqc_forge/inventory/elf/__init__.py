"""Static ELF binary cryptographic discovery engine."""

from __future__ import annotations

from .analyzer import analyze_elf_bytes, analyze_elf_file, analyze_elf_file_if_elf
from .models import (
    ElfDetection,
    ElfDiagnostic,
    ElfHeaderInfo,
    ElfScanResult,
    ElfSymbolRecord,
    ElfSymbolSpec,
)
from .parser import ELF_MAGIC, is_elf_file, parse_elf_bytes

__all__ = [
    "ELF_MAGIC",
    "ElfDetection",
    "ElfDiagnostic",
    "ElfHeaderInfo",
    "ElfScanResult",
    "ElfSymbolRecord",
    "ElfSymbolSpec",
    "analyze_elf_bytes",
    "analyze_elf_file",
    "analyze_elf_file_if_elf",
    "is_elf_file",
    "parse_elf_bytes",
]
