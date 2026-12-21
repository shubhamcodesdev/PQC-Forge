"""Static PE binary cryptographic discovery engine."""

from __future__ import annotations

from .analyzer import analyze_pe_bytes, analyze_pe_file_if_pe
from .models import (
    PeDetection,
    PeDiagnostic,
    PeHeaderInfo,
    PeScanResult,
    PeSymbolRecord,
    PeSymbolSpec,
)
from .parser import DOS_MAGIC, PE_SIGNATURE, parse_pe_bytes

__all__ = [
    "DOS_MAGIC",
    "PE_SIGNATURE",
    "PeDetection",
    "PeDiagnostic",
    "PeHeaderInfo",
    "PeScanResult",
    "PeSymbolRecord",
    "PeSymbolSpec",
    "analyze_pe_bytes",
    "analyze_pe_file_if_pe",
    "parse_pe_bytes",
]
