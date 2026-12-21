# Milestone 02, Stage 2.3 — Mach-O Independent Security & Correctness Audit

**Date:** 2026-12-21
**Scope:** `src/pqc_forge/inventory/macho/*`, `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`, `tests/unit/test_macho.py`
**Final Verdict:** **VERIFIED WITH CONDITIONS**

---

## 1. Executive Summary

The static Mach-O / FAT binary discovery engine (`src/pqc_forge/inventory/macho/`) safely parses 32-bit and 64-bit little- and big-endian Mach-O slices and FAT32/FAT64 universal binaries in pure Python without executing or loading target binaries. Overlapping FAT slices are rejected, cross-slice isolation preserves valid slices when another slice is out-of-bounds, and CBOM export preserves per-slice file offsets without fabricating line numbers.

No **Critical** or **High** defects were found. Independent adversarial probing identified **1 Medium** and **3 Low** findings.

---

## 2. Prioritized Findings

| ID | Severity | Area | File & Lines | Summary |
| --- | --- | --- | --- | --- |
| **MACHO-01** | **Medium** | File Classification | `src/pqc_forge/inventory/macho/analyzer.py:173-177` | **Extensionless `0xCAFEBABE` Java class misclassified as malformed Mach-O FAT:** `path.suffix.lower() not in {".dylib", ".bundle", ".so", ".o", ""}` exempts extensionless files (`""`), so an extensionless Java `.class` file (`0xCAFEBABE`, `major_version=61`) enters `parse_macho_bytes()` and emits `fat-arch-limit` + `truncated-fat` into `ScanReport.errors`. |
| **MACHO-02** | **Low** | Load Commands | `src/pqc_forge/inventory/macho/parser.py:88-94` | **Unterminated dylib string accepted silently:** `_read_cstr_bounded()` stops at `end_limit` when no `\x00` terminator exists inside `cmdsize`, returning the truncated string without a `malformed-load-command` diagnostic. |
| **MACHO-03** | **Low** | FAT Metadata | `src/pqc_forge/inventory/macho/parser.py:345-355` | **FAT vs. inner Mach-O `cputype` mismatch not diagnosed:** `_parse_thin_slice()` ignores `fat_arch.cputype` (`_cpu`), so a mismatch between the FAT table and the inner Mach-O header emits no diagnostic. |
| **MACHO-04** | **Low** | Diagnostics | `src/pqc_forge/inventory/scanner.py:455-510` | **Mixed-slice `stripped` note:** In a FAT binary with one stripped slice and one unstripped slice, `macho_stripped_note` is attached to `reduced_coverage` on findings from both slices rather than only the stripped slice. |

---

## 3. Adversarial Probes & Observed Results

Executed via read-only `PYTHONPATH=src python -c "..."`:
1. **FAT binary with 1 valid slice + 1 out-of-bounds slice (`0xDEADBEEF`)**: Valid slice still analyzed (`1` slice, `1` detection), invalid slice diagnosed (`['invalid-fat-slice']`). **Confirmed safe.**
2. **`FAT_CIGAM_LE` little-endian FAT header**: Parsed `1` slice, detected `['RSA']`. **Confirmed working.**
3. **Unterminated dylib string in `LC_LOAD_DYLIB`**: Returned `'/opt/lib/libcrypto.3.dylibX'` without diagnostic (**MACHO-02**).
4. **Extensionless Java `.class` (`0xCAFEBABE`, `major=61`)**: Misclassified as Mach-O FAT (`True ['fat-arch-limit', 'truncated-fat']`) (**MACHO-01**).
5. **FAT `cputype` (`x86_64`) vs. inner Mach-O (`ARM64`) mismatch**: Parsed as `['ARM64']` with `[]` diagnostics (**MACHO-03**).

---

## 4. Investigation of Initial Implementation `pytest` Failure

During the implementation stage, `test_macho64_le_and_macho32_be_symbols_and_dylibs` initially failed (exit code `1`) because `src/pqc_forge/inventory/macho/registry.py` used `r"^\$s9CryptoKit\b.*(?:P256|P384|P521)"`, and `\b` does not match between `CryptoKit` and the Swift length digit `4` in `_$s9CryptoKit4P256O7SigningO`. Removing `\b` resolved the failure, and all 271 tests subsequently passed.

---

## 5. Quality Gate Results

Executed on Windows 11 (Python 3.13.0):

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest tests/unit/test_macho.py tests/unit/test_pe.py tests/unit/test_elf.py tests/unit/test_ast_python.py tests/unit/test_inventory.py tests/unit/test_cbom.py tests/integration/test_cbom_cli.py -q` | `0` | **72 passed** |
| `PYTHONPATH=src pytest -q` | `0` | **271 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **112 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 76 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 6. Remaining Limitations

- Stripped binaries without `LC_SYMTAB` rely on `LC_LOAD_*` dylibs (`LC_DYLD_EXPORTS_TRIE` and dyld chained fixups are not parsed).
- Generic CommonCrypto (`CCCrypt`) and `SecKey` APIs remain `QuantumRisk.UNKNOWN`.
- Mach-O/FAT scope only (not complete binary coverage or banking-production readiness).
