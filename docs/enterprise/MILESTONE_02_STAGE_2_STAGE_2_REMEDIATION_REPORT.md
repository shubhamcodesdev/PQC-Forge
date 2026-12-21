# Milestone 02, Stage 2, Stage 2 Remediation Report — PE Discovery

**Date:** 2026-12-21
**Source Audit:** `docs/enterprise/MILESTONE_02_STAGE_2_STAGE_2_INDEPENDENT_AUDIT.md`
**Updated Stage Verdict:** **PASS**

---

## 1. Root Causes & Implementation Changes

| ID | Root Cause | Implementation Change |
| --- | --- | --- |
| **PE-01** | `_rva_to_offset()` in `src/pqc_forge/inventory/pe/parser.py` returned the first matching section without checking for overlapping sections covering the same RVA. | Added `_rva_to_offset_checked()` returning `(file_offset, is_ambiguous)` to reject any RVA claimed by multiple sections. Added section-table overlap detection emitting `overlapping-sections` diagnostics, and `ambiguous-import-rva` / `ambiguous-delay-import-rva` diagnostics when import/delay-import tables hit overlapping RVAs. |
| **PE-02** | `analyze_pe_file_if_pe()` in `src/pqc_forge/inventory/pe/analyzer.py` checked `PE_SIGNATURE not in data[:4096]` for non-PE-extension files instead of checking `e_lfanew` at `0x3C`. | Replaced the 4 KiB scan with exact DOS `e_lfanew` bounds validation (`len(data) >= 64`, `e_lfanew >= 64`, `e_lfanew + 4 <= len(data)`, `data[e_lfanew:e_lfanew+4] == PE_SIGNATURE`) while preserving single-open behavior and size limits. |
| **PE-03** | Invalid `DataDirectory[13]` (delay-load import) RVAs were silently skipped in `parser.py` without a diagnostic. | Added explicit `invalid-delay-import-rva` (for out-of-range RVAs or `size < 32`) and `ambiguous-delay-import-rva` diagnostics in `src/pqc_forge/inventory/pe/parser.py`. |

---

## 2. Regression & Adversarial Tests Added

Added 3 regression and interaction tests in `tests/unit/test_pe.py`:
- `test_pe01_overlapping_sections_and_ambiguous_rva_rejected` (tests overlapping sections + ambiguous import & delay-import RVAs)
- `test_pe02_e_lfanew_validation_for_non_pe_extensions` (tests arbitrary `MZ` + `PE\0\0` file rejection vs valid `.bin` PE detection)
- `test_pe03_invalid_and_truncated_delay_load_import_diagnostics` (tests out-of-range and truncated delay-load import directories)

---

## 3. Verification Commands & Exit Codes

Executed on Windows 11 (Python 3.13.0) after all final edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **265 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **106 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 71 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 4. Remaining Limitations

- Generic Windows CNG (`BCrypt*`, `NCrypt*`) and CryptoAPI (`Crypt*`) imports remain `QuantumRisk.UNKNOWN` without argument/constant tracking.
- No `.NET` CLR metadata, Authenticode PKCS#7 signature parsing, disassembly, or runtime tracing.
- PE32/PE32+ scope only. PQC-Forge is not yet a complete banking-production enterprise platform.
