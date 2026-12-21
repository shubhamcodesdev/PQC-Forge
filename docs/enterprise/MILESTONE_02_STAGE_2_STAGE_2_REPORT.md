# Milestone 02, Stage 2, Stage 2 Report — PE Binary Cryptographic Discovery

**Date:** 2026-12-21
**Scope:** Static PE32/PE32+ cryptographic discovery (`src/pqc_forge/inventory/pe/`), scanner/config/CBOM integration, and adversarial tests.
**Final Verdict:** **PASS**

---

## 1. Architecture & Implementation

- `src/pqc_forge/inventory/pe/models.py`: Typed structures (`PeHeaderInfo`, `PeSymbolRecord`, `PeSymbolSpec`, `PeDetection`, `PeDiagnostic`, `PeScanResult`).
- `src/pqc_forge/inventory/pe/parser.py`: Pure-Python, zero-dependency, bounded PE32/PE32+ parser supporting `x86`, `x64`, `ARM64`, `EXE`/`DLL`, Imports, Delay-Load Imports, Exports, Debug RSDS PDB paths, and safe `_rva_to_offset()` translation.
- `src/pqc_forge/inventory/pe/registry.py`: Conservative registry for Windows CNG (`BCrypt`, `NCrypt`), CryptoAPI, Schannel/Cert APIs, and OpenSSL/BoringSSL/wolfSSL/liboqs symbols + DLL resolution (`resolve_pe_library`).
- `src/pqc_forge/inventory/pe/analyzer.py`: Single-open `analyze_pe_file_if_pe()` and `analyze_pe_bytes()`, emitting `stripped-binary` and `missing-imports` diagnostics honestly.
- `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`: Integrated `scan.pe_binary = True` default, preserved `stripped-binary`/`missing-imports` in `ScanReport.limitations`, and ensured CBOM omits `line` while preserving `offset = file_offset`.

---

## 2. Test Coverage & Verification Results

Added 5 comprehensive & adversarial tests in `tests/unit/test_pe.py` covering PE32+ (`x64` EXE), PE32 (`x86` DLL), `ARM64`, Imports/Delay-Imports/Exports/Debug RSDS, negative controls (DLL filename alone, `.rdata` strings, generic `BCryptEncrypt` + `advapi32.dll`), malformed/truncated/invalid-RVA/oversized-section inputs, AST+ELF+PE+CBOM integration, and `pe_binary=False` backward compatibility.

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **262 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **106 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 71 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 3. Known Limitations

- Generic Windows CNG (`BCrypt*`, `NCrypt*`) and CryptoAPI (`Crypt*`) imports do not establish which `pszAlgId` or `ALG_ID` is used at runtime and are reported as `QuantumRisk.UNKNOWN`.
- No `.NET` CLR metadata, Authenticode PKCS#7 signature parsing, disassembly, or runtime tracing in this stage.
- PE scope only (no Mach-O, JAR, APK, or keystores). PQC-Forge is not yet a complete banking-production enterprise platform.
