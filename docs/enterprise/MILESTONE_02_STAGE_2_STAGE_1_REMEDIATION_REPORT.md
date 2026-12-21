# Milestone 02, Stage 2, Stage 1 Remediation Report — ELF Discovery

**Date:** 2026-12-21
**Source Audit:** `docs/enterprise/MILESTONE_02_STAGE_2_STAGE_1_INDEPENDENT_AUDIT.md`
**Updated Stage Verdict:** **PASS**

---

## 1. Root Causes & Implementation Changes

| ID | Root Cause | Implementation Change |
| --- | --- | --- |
| **ELF-01** | OpenSSL-ABI symbols (`EVP_aes_*`, `RSA_*`, `SSL_CTX_new`) hardcoded `library_hint="OpenSSL/libcrypto"` / `"OpenSSL/libssl"` without checking `DT_NEEDED` or BoringSSL symbols. | Marked OpenSSL-ABI specs as `"OpenSSL-compatible"` / `"OpenSSL-compatible-TLS"` in `src/pqc_forge/inventory/elf/registry.py` and added `resolve_elf_library()`, wired in `analyzer.py`. Resolves `"BoringSSL"` when `DT_NEEDED` or `BORINGSSL_*` indicates BoringSSL, `"OpenSSL/libcrypto"`/`"OpenSSL/libssl"` when `libcrypto`/`libssl` is linked, `"OpenSSL-compatible (conflicting DT_NEEDED)"` with uncertainty when both are linked, and `"OpenSSL-compatible (unconfirmed)"` with uncertainty when no `DT_NEEDED` confirms it. |
| **ELF-02** | `parse_elf_bytes()` only parsed section headers (`e_shoff > 0 and e_shnum > 0`), missing dynamic metadata in sectionless ELFs. | Added bounded `PT_LOAD` and `PT_DYNAMIC` program-header parsing, `_vaddr_to_offset()` VA-to-file-offset translation, `DT_HASH` (`nchain`) and `_gnu_hash_symbol_count()` (`DT_GNU_HASH`) symbol-count resolution in `src/pqc_forge/inventory/elf/parser.py`. Emits `missing-section-headers` when `e_shoff == 0`, and `incomplete-dynamic-metadata` when dynamic metadata cannot be safely resolved. |
| **ELF-03** | `stripped_note` was only stored on emitted `ScanFinding.metadata`, disappearing when a stripped ELF yielded 0 detections. | Preserved `stripped-binary` and `missing-section-headers` diagnostics in `ScanReport.limitations` (`extra_limitations` in `src/pqc_forge/inventory/scanner.py`) regardless of whether detections exist, without fabricating findings. |
| **ELF-04** | `scanner.py` called `is_elf_file(path)` and then `analyze_elf_file(path)`, opening the same ELF file twice. | Added `analyze_elf_file_if_elf()` in `src/pqc_forge/inventory/elf/analyzer.py` (opens `path` once, checks 4-byte magic, reads up to `max_bytes`) and switched `scanner.py` to use it while keeping `is_elf_file` and `analyze_elf_file` for API compatibility. |

---

## 2. Regression & Adversarial Tests Added

Added 4 regression/interaction test functions in `tests/unit/test_elf.py`:
- `test_elf01_library_resolution_boringssl_openssl_ambiguous_and_conflicting`
- `test_elf02_sectionless_pt_dynamic_positive_and_incomplete`
- `test_elf03_stripped_zero_detections_preserved_in_report_limitations`
- `test_elf04_single_file_open_per_elf`

---

## 3. Verification Commands & Exit Codes

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **257 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **100 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 66 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 4. Remaining Limitations

- Stripped, statically linked ELF binaries without `.dynsym`, `.symtab`, or `PT_DYNAMIC` yield no symbol findings (explicitly reported via `stripped-binary` / `missing-section-headers` in `ScanReport.limitations`).
- No disassembly, `.rodata` constant extraction, or runtime reachability analysis.
- ELF scope only (no PE, Mach-O, JAR, APK, or firmware unpacking). PQC-Forge is not yet a complete banking-production enterprise platform.
