# Milestone 02, Stage 2, Stage 2 — Final Independent Verification (PE)

**Date:** 2026-12-21
**Verdict:** **VERIFIED**

---

## 1. Files and Functions Inspected

- `docs/enterprise/MILESTONE_02_STAGE_2_STAGE_2_INDEPENDENT_AUDIT.md`
- `docs/enterprise/MILESTONE_02_STAGE_2_STAGE_2_REMEDIATION_REPORT.md`
- `src/pqc_forge/inventory/pe/parser.py`: `_rva_to_offset_checked()`, `_rva_to_offset()`, `parse_pe_bytes()` (section overlap detection, DataDirectory[1], DataDirectory[13], DataDirectory[0], DataDirectory[6]).
- `src/pqc_forge/inventory/pe/analyzer.py`: `analyze_pe_bytes()`, `analyze_pe_file_if_pe()`.
- `tests/unit/test_pe.py`: All 8 PE unit and integration tests.

---

## 2. Independent Verification of Original Findings

| ID | Verification Outcome | Observed Evidence |
| --- | --- | --- |
| **PE-01** (Ambiguous RVA & overlapping sections) | **Closed / Verified** | `_rva_to_offset_checked()` collects all sections matching `rva` and rejects `len(matches) > 1` as `(None, True)`. Section-table parsing detects overlapping virtual address ranges and emits `overlapping-sections`. Import/delay-import parsing emits `ambiguous-import-rva` / `ambiguous-delay-import-rva` with zero fabricated symbols or offsets. |
| **PE-02** (Exact PE signature at `e_lfanew`) | **Closed / Verified** | `analyze_pe_file_if_pe()` validates `len(data) >= 64`, `e_lfanew >= 64`, `e_lfanew + 4 <= len(data)`, and `data[e_lfanew:e_lfanew+4] == PE_SIGNATURE` for non-PE-extension files while preserving single-open behavior and `max_bytes` limits. |
| **PE-03** (Delay-import validation) | **Closed / Verified** | `DataDirectory[13]` emits `invalid-delay-import-rva` for `delay_size < 32` or out-of-range RVAs, and `ambiguous-delay-import-rva` for overlapping sections, while valid RVA/VA delay-load imports continue to extract symbols accurately. |

---

## 3. Additional Adversarial Probes Performed

Executed via read-only `PYTHONPATH=src python -c "..."`:
1. **Partial section overlap** (`[0x1000, 0x1200)` + `[0x1100, 0x1300)` with import table at `0x1100`): Emitted `['overlapping-sections', 'ambiguous-import-rva', 'stripped-binary', 'missing-imports']` and `0` detections.
2. **Clean single/multi-section PE**: Emitted `['stripped-binary']` only (no false `overlapping-sections`).
3. **Decoy `MZ` file with `PE\0\0` at `0x100` and `e_lfanew=0x200`**: `analyze_pe_file_if_pe()` returned `None` (not misclassified as PE).
4. **Size limit on `.exe` (`max_bytes=128`)**: Emitted `['size-limit']`.
5. **Valid delay-load imports**: Extracted `['bcrypt.dll', 'BCryptGenRandom']` cleanly.

---

## 4. Quality Gate & Focused Test Results

Executed on Windows 11 (Python 3.13.0):

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest tests/unit/test_pe.py tests/unit/test_elf.py tests/unit/test_ast_python.py tests/unit/test_inventory.py tests/unit/test_cbom.py tests/integration/test_cbom_cli.py -q` | `0` | **66 passed** |
| `PYTHONPATH=src pytest -q` | `0` | **265 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **106 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 71 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 5. Remaining Limitations (Within Declared Scope)

- Generic Windows CNG (`BCrypt*`, `NCrypt*`) and CryptoAPI (`Crypt*`) imports remain `QuantumRisk.UNKNOWN` without argument/constant tracking.
- No `.NET` CLR metadata, Authenticode PKCS#7 signature parsing, disassembly, or runtime tracing.
- PE32/PE32+ scope only (not full Windows binary coverage or banking-production readiness).
