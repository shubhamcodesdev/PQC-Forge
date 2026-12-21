"""Static Mach-O and FAT binary cryptographic analyzer."""

from __future__ import annotations

import struct
from pathlib import Path

from ...models import QuantumRisk
from .models import MachoDetection, MachoDiagnostic, MachoScanResult
from .parser import (
    _MAX_FAT_ARCHES,
    FAT_MAGIC_BE,
    MACHO_FAT_MAGICS,
    MACHO_THIN_MAGICS,
    parse_macho_bytes,
)
from .registry import classify_macho_dylib, match_macho_symbol, resolve_macho_library


def analyze_macho_bytes(data: bytes, *, path: str = "<bytes>") -> MachoScanResult:
    """Analyze Mach-O or FAT binary bytes without executing or loading."""
    parsed = parse_macho_bytes(data, path=path)
    diagnostics = list(parsed.diagnostics or [])
    slices = list(parsed.slices or [])
    dylibs = list(parsed.dylibs or [])
    symbols = list(parsed.symbols or [])

    if not slices:
        return MachoScanResult(is_fat=parsed.is_fat, diagnostics=diagnostics)

    header_by_slice = {(s.slice_offset, s.cpu_type): s for s in slices}
    for sl in slices:
        if sl.stripped:
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="stripped-binary",
                    message=(
                        f"Mach-O slice {sl.cpu_type} @ 0x{sl.slice_offset:x} in {path} is stripped "
                        "(LC_SYMTAB absent); discovery is limited to dylib dependencies"
                    ),
                )
            )

    detections: list[MachoDetection] = []
    seen: set[tuple[str, str, str, int]] = set()

    # 1. Dylib / framework dependencies per slice
    for dylib in dylibs:
        info = classify_macho_dylib(dylib.path)
        if info is None:
            continue
        alg_name, family, alg_class, lib_label = info
        key = ("linked-dylib", dylib.path, dylib.slice_arch, dylib.slice_offset)
        if key in seen:
            continue
        seen.add(key)
        sl_header = header_by_slice[(dylib.slice_offset, dylib.slice_arch)]
        detections.append(
            MachoDetection(
                rule_id=f"macho.dylib.{lib_label.lower().replace('/', '_').replace('.', '_').replace(' ', '_')}",
                algorithm=alg_name,
                family=family,
                algorithm_class=alg_class,
                quantum_risk=QuantumRisk.UNKNOWN,
                operation="linked-dylib",
                evidence_kind="linked-dylib",
                symbol_name=dylib.path,
                slice_arch=dylib.slice_arch,
                slice_offset=dylib.slice_offset,
                file_offset=dylib.file_offset,
                library=lib_label,
                confidence=0.65,
                evidence=f"{dylib.command} {dylib.path} ({dylib.slice_arch} @ 0x{dylib.slice_offset:x})",
                header=sl_header,
                primitive="unknown",
                uncertainty="dylib/framework linkage does not prove active algorithm usage",
            )
        )

    # 2. Symbols per slice
    dylibs_by_slice: dict[int, list[str]] = {}
    syms_by_slice: dict[int, set[str]] = {}
    for dylib in dylibs:
        dylibs_by_slice.setdefault(dylib.slice_offset, []).append(dylib.path)
    for sym in symbols:
        syms_by_slice.setdefault(sym.slice_offset, set()).add(sym.name)

    for sym in symbols:
        spec = match_macho_symbol(sym.name)
        if spec is None:
            continue
        key = (spec.rule_id, sym.name, sym.slice_arch, sym.slice_offset)
        if key in seen:
            continue
        seen.add(key)
        sl_header = header_by_slice[(sym.slice_offset, sym.slice_arch)]
        resolved_lib, lib_uncertainty = resolve_macho_library(
            spec.library_hint,
            dylibs_by_slice.get(sym.slice_offset, []),
            syms_by_slice.get(sym.slice_offset, set()),
        )
        uncertainty_parts = [p for p in (spec.uncertainty, lib_uncertainty) if p]
        combined_uncertainty = "; ".join(uncertainty_parts) if uncertainty_parts else None
        evidence_kind = (
            "generic-api"
            if spec.quantum_risk is QuantumRisk.UNKNOWN and spec.family.value == "unknown"
            else "symbol"
        )
        linkage = "imported" if sym.imported else ("exported" if sym.exported else "local")
        detections.append(
            MachoDetection(
                rule_id=spec.rule_id,
                algorithm=spec.algorithm,
                family=spec.family,
                algorithm_class=spec.algorithm_class,
                quantum_risk=spec.quantum_risk,
                operation=spec.operation,
                evidence_kind=evidence_kind,
                symbol_name=sym.name,
                slice_arch=sym.slice_arch,
                slice_offset=sym.slice_offset,
                file_offset=sym.file_offset,
                library=resolved_lib,
                confidence=spec.confidence,
                evidence=(
                    f"Mach-O {linkage} symbol {sym.name} @ offset 0x{sym.file_offset:x} "
                    f"({sym.slice_arch} slice @ 0x{sym.slice_offset:x})"
                ),
                header=sl_header,
                primitive=spec.primitive,
                uncertainty=combined_uncertainty,
            )
        )

    return MachoScanResult(
        is_fat=parsed.is_fat,
        slices=slices,
        dylibs=dylibs,
        symbols=symbols,
        detections=detections,
        diagnostics=diagnostics,
    )


def analyze_macho_file_if_macho(
    path: Path,
    *,
    relative_path: str | None = None,
    max_bytes: int = 1_048_576,
) -> MachoScanResult | None:
    """Open ``path`` once, return ``None`` if not Mach-O/FAT, else analyze bounded bytes."""
    display_path = relative_path or str(path)
    if path.suffix.lower() == ".class":
        return None
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
            if magic not in MACHO_THIN_MAGICS and magic not in MACHO_FAT_MAGICS:
                return None
            rest = handle.read(max_bytes - 4 + 1)
    except OSError as exc:
        return MachoScanResult(
            diagnostics=[
                MachoDiagnostic(
                    path=display_path,
                    kind="read-error",
                    message=f"cannot read Mach-O file {display_path}: {type(exc).__name__}: {exc}",
                )
            ]
        )

    data = magic + rest
    if len(data) > max_bytes:
        return MachoScanResult(
            diagnostics=[
                MachoDiagnostic(
                    path=display_path,
                    kind="size-limit",
                    message=f"Mach-O file {display_path} exceeds size limit ({max_bytes} bytes)",
                )
            ]
        )

    # Guard against Java .class files (which also begin with 0xCAFEBABE):
    # in Java class files, bytes 4..8 are (minor_version, major_version in [45, 100]).
    if magic == FAT_MAGIC_BE and len(data) >= 8:
        (nfat,) = struct.unpack_from(">I", data, 4)
        minor_ver, major_ver = struct.unpack_from(">HH", data, 4)
        if nfat > _MAX_FAT_ARCHES and 45 <= major_ver <= 100 and minor_ver in {0, 1, 2, 3, 65535}:
            return None

    return analyze_macho_bytes(data, path=display_path)
