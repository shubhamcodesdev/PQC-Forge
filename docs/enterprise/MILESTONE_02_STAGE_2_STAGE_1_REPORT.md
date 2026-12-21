# Milestone 02, Stage 2, Stage 1 Report — ELF Binary Cryptographic Discovery

**Date:** 2026-12-21
**Scope:** Static ELF32/ELF64 cryptographic discovery (`src/pqc_forge/inventory/elf/`), scanner/config/CBOM/SARIF integration, and adversarial test suite.
**Final Verdict:** **PASS**

---

## 1. Architecture & Implementation

- `src/pqc_forge/inventory/elf/models.py`: Typed structures (`ElfHeaderInfo`, `ElfSymbolRecord`, `ElfSymbolSpec`, `ElfDetection`, `ElfDiagnostic`, `ElfScanResult`).
- `src/pqc_forge/inventory/elf/parser.py`: Zero-dependency, bounded pure-Python ELF32/ELF64 parser supporting little/big-endian, `.dynsym`, `.symtab`, and `.dynamic` (`DT_NEEDED`).
- `src/pqc_forge/inventory/elf/registry.py`: Conservative symbol and `DT_NEEDED` registry (OpenSSL/libcrypto/libssl, BoringSSL, wolfSSL, liboqs) separating specific algorithm symbols, TLS APIs, generic crypto APIs, and linked-library indicators.
- `src/pqc_forge/inventory/elf/analyzer.py`: Safe bounded file/bytes analyzer emitting `stripped-binary` diagnostics without fabricating findings.
- `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`, `src/pqc_forge/reporting/renderers.py`: Integrated ELF scanning (`scan.elf_binary = True` default), preserved `line=0` without fabricating source lines in CBOM (`offset=file_offset`, `line` omitted) or SARIF (`region` omitted when `line < 1`).

---

## 2. Test Coverage & Verification Results

Added 7 comprehensive & adversarial tests in `tests/unit/test_elf.py` covering ELF64 LE (`x86_64`, `ET_DYN`), ELF32 BE (`s390x`, `ET_EXEC`), stripped binaries (`AArch64`), `.rodata` string negative tests, filename-only & generic `EVP_DigestInit_ex` negative tests, malformed/truncated/empty/oversized ELF handling, AST+ELF+CBOM integration, and `elf_binary=False` backward compatibility.

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **253 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **100 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 66 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 3. Known Limitations

- Stripped, statically linked ELF binaries without `.dynsym` or `.dynamic` yield no symbol findings (reported explicitly as `stripped-binary` reduced coverage).
- No disassembly, `.rodata` OID/constant extraction, or runtime reachability analysis.
- ELF scope only (no PE, Mach-O, JAR, APK, or firmware unpacking). PQC-Forge is not yet a complete banking-production enterprise platform.
