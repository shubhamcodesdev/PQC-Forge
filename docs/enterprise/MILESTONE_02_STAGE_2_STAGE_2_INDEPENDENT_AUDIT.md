# Independent Adversarial Audit — PQC-Forge PE Binary Discovery

**Date:** 2026-12-21
**Scope:** `src/pqc_forge/inventory/pe/*`, `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`, `tests/unit/test_pe.py`
**Final Verdict:** **VERIFIED WITH CONDITIONS**

---

## 1. Executive Summary

The static PE32/PE32+ binary discovery engine (`src/pqc_forge/inventory/pe/`) safely parses DOS/COFF/Optional headers, sections, standard imports, delay-load imports, exports, and CodeView `RSDS` debug info in pure Python without executing or loading target binaries. All bounds checks, negative controls, CBOM integration (`line` omitted, `offset` preserved), and `pe_binary=False` backward compatibility behave as designed.

No **Critical** or **High** defects were found. Independent adversarial probing identified **1 Medium** and **2 Low** findings regarding overlapping-section RVA ambiguity, `e_lfanew` detection for non-standard extensions, and missing diagnostics for invalid delay-load import RVAs.

---

## 2. Prioritized Findings

| ID | Severity | Area | File & Lines | Summary |
| --- | --- | --- | --- | --- |
| **PE-01** | **Medium** | RVA Translation | `src/pqc_forge/inventory/pe/parser.py:48-61` | **Overlapping sections not rejected as ambiguous:** `_rva_to_offset()` returns the first matching section in `sections` without checking if multiple sections cover the same RVA. In a crafted PE with two overlapping sections at `0x1000`, `_rva_to_offset` silently selects `.sec0` with zero diagnostics. |
| **PE-02** | **Low** | PE Identification | `src/pqc_forge/inventory/pe/analyzer.py:169` | **4 KiB `PE_SIGNATURE` scan heuristic:** `analyze_pe_file_if_pe()` checks `PE_SIGNATURE not in data[:4096]` for non-PE-extension files instead of reading `e_lfanew` at `0x3C` and verifying `data[e_lfanew:e_lfanew+4] == PE_SIGNATURE`. |
| **PE-03** | **Low** | Diagnostics | `src/pqc_forge/inventory/pe/parser.py:293-295` | **Silent invalid delay-load RVA:** Unlike `DataDirectory[1]` (which emits `invalid-import-rva`), an invalid `DataDirectory[13]` RVA (`delay_off is None`) is silently skipped without a diagnostic. |

---

## 3. Reproducible Evidence

Executed via read-only `PYTHONPATH=src python -c "..."`:

- **PE-01 (Overlapping sections at RVA `0x1000`):**
  - Input: Synthetic PE32+ with `.sec0` (`RVA 0x1000`, `raw 0x400`) and `.sec1` (`RVA 0x1000`, `raw 0x500`), import directory at `RVA 0x1000`.
  - Observed: `1_overlap_diags: []` (no ambiguity diagnostic or rejection).
- **Verified Safe Controls:**
  - `notes.txt` starting with `"MZ_HEADER = 1\nRSA_generate_key_ex\n"` -> `2_mz_text_treated_as_pe: False` (not misclassified as PE).
  - `payload.bin` (real PE with `.bin` extension) -> `3_pe_with_bin_ext_detected: True`.
  - Exported `RSA_generate_key_ex` -> `4_export_syms: [('RSA_generate_key_ex', 'export', 1044)]` (accurate file offset, no fabricated line number).

---

## 4. Investigation of Initial `ruff` / `mypy` Exit Code 1

During initial implementation, `ruff check` flagged `SIM102` (nested `if` in `src/pqc_forge/inventory/pe/parser.py:382`) and `mypy` flagged `assignment` (`key` variable reused with different tuple type in `src/pqc_forge/inventory/pe/analyzer.py:81`). Both were fixed before the final verification run, after which all quality gates exited `0`.

---

## 5. Quality Gate Results (Executed After Final Edit)

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **262 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` on `TestStatus` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **106 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 71 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 6. Recommended Follow-Up

1. Update `_rva_to_offset()` in `parser.py` to count matching sections and reject/diagnose ambiguous overlapping-section RVA mappings (`PE-01`).
2. Check `e_lfanew` directly in `analyze_pe_file_if_pe()` instead of scanning `data[:4096]` (`PE-02`).
3. Emit `invalid-delay-import-rva` when `delay_rva > 0` fails `_rva_to_offset()` (`PE-03`).
