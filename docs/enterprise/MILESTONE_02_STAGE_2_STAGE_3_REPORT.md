# Milestone 02, Stage 2, Stage 3 Report — Mach-O Binary Discovery

**Date:** 2026-12-21
**Scope:** Static Mach-O (32/64, LE/BE) and FAT/universal (32/64) cryptographic discovery (`src/pqc_forge/inventory/macho/`), scanner/config/CBOM integration, and adversarial tests.
**Final Verdict:** **PASS**

---

## 1. Architecture & Implementation

- `src/pqc_forge/inventory/macho/models.py`: Typed structures (`MachoSliceHeader`, `MachoDylibRecord`, `MachoSymbolRecord`, `MachoSymbolSpec`, `MachoDetection`, `MachoDiagnostic`, `MachoScanResult`).
- `src/pqc_forge/inventory/macho/parser.py`: Pure-Python, zero-dependency, bounded thin Mach-O and FAT32/FAT64 parser with overlapping-slice rejection and per-slice bounds checks.
- `src/pqc_forge/inventory/macho/registry.py`: Conservative registry for Apple CommonCrypto, Security.framework, CryptoKit, OpenSSL, BoringSSL, LibreSSL, wolfSSL, and liboqs, with leading-`_` normalization and dylib-aware `resolve_macho_library()`.
- `src/pqc_forge/inventory/macho/analyzer.py`: Single-open `analyze_macho_file_if_macho()` (including Java `.class` `0xCAFEBABE` guard) and `analyze_macho_bytes()`.
- `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`: Integrated `scan.macho_binary = True` default, preserved `stripped-binary` diagnostics in `ScanReport.limitations`, and ensured CBOM omits `line` while preserving `offset = file_offset`.

---

## 2. Test Coverage & Verification Results

Added 6 comprehensive & adversarial tests in `tests/unit/test_macho.py` covering Mach-O 64 LE (`ARM64`), Mach-O 32 BE (`PowerPC`), FAT32/FAT64 multi-slice (`x86_64` + `ARM64`), `LC_LOAD_*` dylibs, `LC_SYMTAB`, CommonCrypto/Security/CryptoKit/OpenSSL/liboqs symbols, stripped binaries, Java `.class` guard, overlapping FAT slices, oversized `ncmds`/`nfat_arch`, single-open, size limits, CBOM export, and `macho_binary=False`.

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **271 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **112 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 76 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 3. Known Limitations

- Stripped Mach-O binaries without `LC_SYMTAB` rely on `LC_LOAD_*` dylibs; `LC_DYLD_EXPORTS_TRIE` / chained fixups are not parsed in this stage.
- Generic CommonCrypto (`CCCrypt`) and `SecKey` APIs remain `QuantumRisk.UNKNOWN`.
- Mach-O/FAT scope only (not complete binary coverage or banking-production readiness).
