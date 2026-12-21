# Mach-O Stage 2.3 — Final Independent Remediation Verification

**Date:** 2026-12-21
**Verdict:** **VERIFIED**

---

## 1. Independent Verification of Original Findings

| ID | Verification Outcome | Observed Evidence |
| --- | --- | --- |
| **MACHO-01** (Java `.class` vs. FAT Mach-O) | **Closed / Verified** | `analyze_macho_file_if_macho()` in `src/pqc_forge/inventory/macho/analyzer.py` checks `45 <= major_ver <= 100 and minor_ver in {0, 1, 2, 3, 65535}` for `0xCAFEBABE` when `nfat > _MAX_FAT_ARCHES`. Extensionless Java 1.1 (`major=45`), Java 23 preview (`major=67, minor=65535`), and `.class` (`major=68`) all return `None`, while malformed `nfat=40` (`major=40`) still emits `['fat-arch-limit', 'truncated-fat']`. |
| **MACHO-02** (Bounded C strings) | **Closed / Verified** | `_read_cstr_bounded()` in `src/pqc_forge/inventory/macho/parser.py` returns `(text, is_terminated)`. Empty dylib strings produce `0` detections; unterminated dylib strings emit `malformed-load-command` without fabricating dependencies; unterminated symbol names emit `malformed-symtab` and are skipped. |
| **MACHO-03** (FAT CPU metadata mismatch) | **Closed / Verified** | `_parse_thin_slice()` checks `expected_cputype != cputype`, emits `fat-cpu-mismatch` naming both CPU types, and rejects the mismatched slice while preserving valid matching slices in the same FAT binary (`[('SHA-256', 'x86_64')] ['fat-cpu-mismatch']`). |
| **MACHO-04** (Slice-scoped `reduced_coverage`) | **Closed / Verified** | `scan_project()` in `src/pqc_forge/inventory/scanner.py` scopes `stripped_by_slice` by `(sl.cpu_type, sl.slice_offset)`. Even with duplicate CPU types (`ARM64`) at two different offsets (`48` unstripped vs `130` stripped), `reduced_coverage` is attached only to offset `130` and never leaks to offset `48`. |

---

## 2. Quality Gate Results (Executed After Final State)

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest tests/unit/test_macho.py tests/unit/test_pe.py tests/unit/test_elf.py tests/unit/test_ast_python.py tests/unit/test_inventory.py tests/unit/test_cbom.py tests/integration/test_cbom_cli.py -q` | `0` | **76 passed** |
| `PYTHONPATH=src pytest -q` | `0` | **275 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **112 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 76 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 3. Remaining Limitations (Within Declared Scope)

- Stripped Mach-O binaries without `LC_SYMTAB` rely on `LC_LOAD_*` dylibs (`LC_DYLD_EXPORTS_TRIE` and dyld chained fixups are not parsed).
- Generic CommonCrypto (`CCCrypt`) and `SecKey` APIs remain `QuantumRisk.UNKNOWN`.
- Mach-O/FAT scope only (not complete binary coverage or banking-production readiness).
