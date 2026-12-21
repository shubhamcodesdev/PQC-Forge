# Milestone 02, Stage 2.3 Remediation Report — Mach-O Discovery

**Date:** 2026-12-21
**Source Audit:** `docs/enterprise/MILESTONE_02_STAGE_2_STAGE_3_INDEPENDENT_AUDIT.md`
**Updated Stage Verdict:** **PASS**

---

## 1. Root Causes & Implementation Changes

| ID | Root Cause | Implementation Change |
| --- | --- | --- |
| **MACHO-01** | `analyze_macho_file_if_macho()` in `src/pqc_forge/inventory/macho/analyzer.py` exempted `""` in its extension guard, allowing extensionless `0xCAFEBABE` Java `.class` files to enter `parse_macho_bytes()`. | Replaced the extension exemption with header-level Java class-version recognition (`45 <= major_ver <= 100` and `minor_ver in {0, 1, 2, 3, 65535}`) independent of filename extension, while preserving malformed Mach-O FAT diagnostics (e.g., `nfat=99999`). |
| **MACHO-02** | `_read_cstr_bounded()` in `src/pqc_forge/inventory/macho/parser.py` fell back to `end_limit` when no `\x00` byte was present. | Updated `_read_cstr_bounded()` to return `(text, is_terminated)` (`("", False)` when unterminated). Unterminated dylib names now emit `malformed-load-command` without fabricating dependencies; unterminated symbol names emit `malformed-symtab` and are skipped. |
| **MACHO-03** | `_parse_thin_slice()` ignored `fat_arch.cputype` from the enclosing FAT header. | Passed `expected_cputype` into `_parse_thin_slice()`. When `expected_cputype != cputype`, `parse_macho_bytes()` emits `fat-cpu-mismatch` naming both CPU types and rejects the mismatched slice conservatively. |
| **MACHO-04** | `scan_project()` in `src/pqc_forge/inventory/scanner.py` stored a single `macho_stripped_note` applied to all slices in a FAT binary. | Built `stripped_by_slice: dict[tuple[str, int], str]` keyed by `(sl.cpu_type, sl.slice_offset)` so `reduced_coverage` metadata is attached only to findings from stripped slices, while preserving report-level `stripped-binary` limitations. |

---

## 2. Regression Tests Added

Added 4 regression tests in `tests/unit/test_macho.py`:
- `test_macho01_extensionless_java_class_not_misclassified`
- `test_macho02_unterminated_dylib_string_emits_diagnostic`
- `test_macho03_fat_cputype_mismatch_diagnosed_and_rejected`
- `test_macho04_mixed_fat_stripped_note_scoped_to_stripped_slice` (tests both `[unstripped, stripped]` and `[stripped, unstripped]` orderings)

---

## 3. Verification Commands & Exit Codes

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **275 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **112 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 76 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 4. Remaining Limitations

- Stripped Mach-O binaries without `LC_SYMTAB` rely on `LC_LOAD_*` dylibs (`LC_DYLD_EXPORTS_TRIE` and dyld chained fixups are not parsed).
- Generic CommonCrypto (`CCCrypt`) and `SecKey` APIs remain `QuantumRisk.UNKNOWN`.
- Mach-O/FAT scope only (not complete binary coverage or banking-production readiness).
