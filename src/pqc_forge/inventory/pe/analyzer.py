"""Static PE binary cryptographic analyzer."""

from __future__ import annotations

import struct
from pathlib import Path

from ...models import QuantumRisk
from .models import PeDetection, PeDiagnostic, PeScanResult
from .parser import DOS_MAGIC, PE_SIGNATURE, parse_pe_bytes
from .registry import classify_pe_dll, match_pe_symbol, resolve_pe_library


def analyze_pe_bytes(data: bytes, *, path: str = "<bytes>") -> PeScanResult:
    """Analyze PE32/PE32+ binary bytes without executing or loading the binary."""
    parsed = parse_pe_bytes(data, path=path)
    diagnostics = list(parsed.diagnostics or [])
    if parsed.header is None:
        return PeScanResult(diagnostics=diagnostics)

    header = parsed.header
    imported_dlls = list(parsed.imported_dlls or [])
    symbols = list(parsed.symbols or [])
    detections: list[PeDetection] = []
    seen: set[tuple[str, str, str, str | None]] = set()

    if header.stripped:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="stripped-binary",
                message=f"PE binary {path} has no COFF symbol table or PDB debug info; discovery relies on import/export tables",
            )
        )
    if not header.has_imports and not header.has_delay_imports and not header.has_exports:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="missing-imports",
                message=f"PE binary {path} has no import, delay-import, or export tables",
            )
        )

    # 1. Dedicated crypto/TLS DLL dependencies
    for dll in imported_dlls:
        dll_info = classify_pe_dll(dll)
        if dll_info is None:
            continue
        alg_name, family, alg_class, lib_label = dll_info
        key = ("linked-dll", dll.lower(), "import", None)
        if key in seen:
            continue
        seen.add(key)
        detections.append(
            PeDetection(
                rule_id=f"pe.dll.{lib_label.lower().replace('/', '_').replace(' ', '_')}",
                algorithm=alg_name,
                family=family,
                algorithm_class=alg_class,
                quantum_risk=QuantumRisk.UNKNOWN,
                operation="linked-dll",
                evidence_kind="linked-dll",
                symbol_name=dll,
                source="import",
                file_offset=None,
                dll_name=dll,
                library=lib_label,
                confidence=0.65,
                evidence=f"PE import DLL {dll} ({header.pe_format} {header.machine} {header.pe_type})",
                header=header,
                primitive="unknown",
                uncertainty="DLL import presence does not prove active algorithm usage",
            )
        )

    # 2. Imported, delay-imported, and exported API symbols
    all_symbol_names = {sym.name for sym in symbols}
    for sym in symbols:
        spec = match_pe_symbol(sym.name)
        if spec is None:
            continue
        sym_key = (spec.rule_id, sym.name, sym.source, sym.dll_name)
        if sym_key in seen:
            continue
        seen.add(sym_key)
        resolved_lib, lib_uncertainty = resolve_pe_library(
            spec.library_hint, sym.dll_name, imported_dlls, all_symbol_names
        )
        uncertainty_parts = [p for p in (spec.uncertainty, lib_uncertainty) if p]
        combined_uncertainty = "; ".join(uncertainty_parts) if uncertainty_parts else None
        evidence_kind = (
            "generic-api"
            if spec.quantum_risk is QuantumRisk.UNKNOWN and spec.family.value == "unknown"
            else sym.source
        )
        conf = (
            spec.confidence
            if sym.source == "import"
            else max(0.50, round(spec.confidence - 0.05, 2))
        )
        offset_str = f" @ offset 0x{sym.file_offset:x}" if sym.file_offset is not None else ""
        dll_str = f" from {sym.dll_name}" if sym.dll_name else ""
        detections.append(
            PeDetection(
                rule_id=spec.rule_id,
                algorithm=spec.algorithm,
                family=spec.family,
                algorithm_class=spec.algorithm_class,
                quantum_risk=spec.quantum_risk,
                operation=spec.operation,
                evidence_kind=evidence_kind,
                symbol_name=sym.name,
                source=sym.source,
                file_offset=sym.file_offset,
                dll_name=sym.dll_name,
                library=resolved_lib,
                confidence=conf,
                evidence=(
                    f"PE {sym.source} {sym.name}{dll_str}{offset_str} "
                    f"({header.pe_format} {header.machine} {header.pe_type})"
                ),
                header=header,
                primitive=spec.primitive,
                uncertainty=combined_uncertainty,
            )
        )

    return PeScanResult(
        header=header,
        imported_dlls=imported_dlls,
        symbols=symbols,
        detections=detections,
        diagnostics=diagnostics,
    )


def analyze_pe_file_if_pe(
    path: Path,
    *,
    relative_path: str | None = None,
    max_bytes: int = 1_048_576,
) -> PeScanResult | None:
    """Open ``path`` once, return ``None`` if not MZ/PE, else analyze bounded bytes."""
    display_path = relative_path or str(path)
    pe_suffixes = {".exe", ".dll", ".sys", ".ocx", ".pyd", ".scr"}
    try:
        with path.open("rb") as handle:
            magic = handle.read(2)
            if magic != DOS_MAGIC:
                return None
            rest = handle.read(max_bytes - 2 + 1)
    except OSError as exc:
        if path.suffix.lower() in pe_suffixes:
            return PeScanResult(
                diagnostics=[
                    PeDiagnostic(
                        path=display_path,
                        kind="read-error",
                        message=f"cannot read PE file {display_path}: {type(exc).__name__}: {exc}",
                    )
                ]
            )
        return None

    data = magic + rest
    if len(data) > max_bytes:
        return PeScanResult(
            diagnostics=[
                PeDiagnostic(
                    path=display_path,
                    kind="size-limit",
                    message=f"PE file {display_path} exceeds size limit ({max_bytes} bytes)",
                )
            ]
        )

    # Non-PE files without a PE extension must have a valid DOS e_lfanew pointing
    # directly to the 4-byte PE\0\0 signature.
    if path.suffix.lower() not in pe_suffixes:
        if len(data) < 64:
            return None
        (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
        if e_lfanew < 64 or e_lfanew + 4 > len(data):
            return None
        if data[e_lfanew : e_lfanew + 4] != PE_SIGNATURE:
            return None
    return analyze_pe_bytes(data, path=display_path)
