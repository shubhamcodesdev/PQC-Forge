"""Static ELF binary cryptographic analyzer."""

from __future__ import annotations

from pathlib import Path

from ...models import QuantumRisk
from .models import ElfDetection, ElfDiagnostic, ElfScanResult
from .parser import ELF_MAGIC, parse_elf_bytes
from .registry import classify_needed_library, match_elf_symbol, resolve_elf_library


def analyze_elf_bytes(data: bytes, *, path: str = "<bytes>") -> ElfScanResult:
    """Analyze ELF binary bytes without executing or loading the binary."""
    parsed = parse_elf_bytes(data, path=path)
    diagnostics = list(parsed.diagnostics or [])
    if parsed.header is None:
        return ElfScanResult(diagnostics=diagnostics)

    header = parsed.header
    needed = list(parsed.needed_libraries or [])
    symbols = list(parsed.symbols or [])
    detections: list[ElfDetection] = []
    seen: set[tuple[str, str, str]] = set()

    if header.stripped:
        diagnostics.append(
            ElfDiagnostic(
                path=path,
                kind="stripped-binary",
                message=f"ELF binary {path} is stripped (.symtab absent); discovery is limited to dynamic symbols and metadata",
            )
        )

    # 1. Linked library indicators (DT_NEEDED)
    for soname in needed:
        lib_info = classify_needed_library(soname)
        if lib_info is None:
            continue
        alg_name, family, alg_class, lib_label = lib_info
        key = ("linked-library", soname, ".dynamic")
        if key in seen:
            continue
        seen.add(key)
        detections.append(
            ElfDetection(
                rule_id=f"elf.needed.{lib_label.lower().replace('/', '_').replace(' ', '_')}",
                algorithm=alg_name,
                family=family,
                algorithm_class=alg_class,
                quantum_risk=QuantumRisk.UNKNOWN,
                operation="linked-library",
                evidence_kind="linked-library",
                symbol_name=soname,
                section=".dynamic",
                file_offset=None,
                library=lib_label,
                confidence=0.65,
                evidence=f"DT_NEEDED {soname} ({header.elf_class} {header.machine} {header.elf_type})",
                header=header,
                primitive="unknown",
                uncertainty="linked library presence does not prove active algorithm usage",
            )
        )

    # 2. Cryptographic & TLS symbols (.dynsym / .symtab)
    all_symbol_names = {sym.name for sym in symbols}
    for sym in symbols:
        spec = match_elf_symbol(sym.name)
        if spec is None:
            continue
        key = (spec.rule_id, sym.name, sym.section)
        if key in seen:
            continue
        seen.add(key)
        resolved_lib, lib_uncertainty = resolve_elf_library(
            spec.library_hint, needed, all_symbol_names
        )
        uncertainty_parts = [p for p in (spec.uncertainty, lib_uncertainty) if p]
        combined_uncertainty = "; ".join(uncertainty_parts) if uncertainty_parts else None
        evidence_kind = (
            "generic-symbol"
            if spec.quantum_risk is QuantumRisk.UNKNOWN and spec.family.value == "unknown"
            else "symbol"
        )
        conf = (
            spec.confidence
            if sym.section == ".dynsym"
            else max(0.50, round(spec.confidence - 0.05, 2))
        )
        linkage = "imported" if sym.imported else "defined"
        detections.append(
            ElfDetection(
                rule_id=spec.rule_id,
                algorithm=spec.algorithm,
                family=spec.family,
                algorithm_class=spec.algorithm_class,
                quantum_risk=spec.quantum_risk,
                operation=spec.operation,
                evidence_kind=evidence_kind,
                symbol_name=sym.name,
                section=sym.section,
                file_offset=sym.file_offset,
                library=resolved_lib,
                confidence=conf,
                evidence=(
                    f"{sym.section} {linkage} symbol {sym.name} @ offset 0x{sym.file_offset:x} "
                    f"({header.elf_class} {header.machine})"
                ),
                header=header,
                primitive=spec.primitive,
                uncertainty=combined_uncertainty,
            )
        )

    return ElfScanResult(
        header=header,
        needed_libraries=needed,
        symbols=symbols,
        detections=detections,
        diagnostics=diagnostics,
    )


def analyze_elf_file_if_elf(
    path: Path,
    *,
    relative_path: str | None = None,
    max_bytes: int = 1_048_576,
) -> ElfScanResult | None:
    """Open ``path`` once, return ``None`` if not ELF, else analyze bounded bytes."""
    display_path = relative_path or str(path)
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
            if magic != ELF_MAGIC:
                return None
            rest = handle.read(max_bytes - 4 + 1)
    except OSError as exc:
        return ElfScanResult(
            diagnostics=[
                ElfDiagnostic(
                    path=display_path,
                    kind="read-error",
                    message=f"cannot read ELF file {display_path}: {type(exc).__name__}: {exc}",
                )
            ]
        )
    data = magic + rest
    if len(data) > max_bytes:
        return ElfScanResult(
            diagnostics=[
                ElfDiagnostic(
                    path=display_path,
                    kind="size-limit",
                    message=f"ELF file {display_path} exceeds size limit ({max_bytes} bytes)",
                )
            ]
        )
    return analyze_elf_bytes(data, path=display_path)


def analyze_elf_file(
    path: Path,
    *,
    relative_path: str | None = None,
    max_bytes: int = 1_048_576,
) -> ElfScanResult:
    """Safely read up to ``max_bytes`` of an ELF file and analyze it."""
    display_path = relative_path or str(path)
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return ElfScanResult(
                diagnostics=[
                    ElfDiagnostic(
                        path=display_path,
                        kind="size-limit",
                        message=f"ELF file {display_path} exceeds size limit ({size} > {max_bytes} bytes)",
                    )
                ]
            )
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        return ElfScanResult(
            diagnostics=[
                ElfDiagnostic(
                    path=display_path,
                    kind="read-error",
                    message=f"cannot read ELF file {display_path}: {type(exc).__name__}: {exc}",
                )
            ]
        )
    if len(data) > max_bytes:
        return ElfScanResult(
            diagnostics=[
                ElfDiagnostic(
                    path=display_path,
                    kind="size-limit",
                    message=f"ELF file {display_path} exceeds size limit ({max_bytes} bytes)",
                )
            ]
        )
    return analyze_elf_bytes(data, path=display_path)
