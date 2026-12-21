# Independent Adversarial Audit — PQC-Forge ELF Binary Discovery

**Date:** 2026-12-21
**Scope:** `src/pqc_forge/inventory/elf/*`, `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `src/pqc_forge/cbom/builder.py`, `src/pqc_forge/reporting/renderers.py`, `tests/unit/test_elf.py`
**Final Verdict:** **VERIFIED WITH CONDITIONS**

---

## 1. Executive Summary

The static ELF binary discovery engine (`src/pqc_forge/inventory/elf/`) safely parses ELF32/ELF64 little- and big-endian binaries in pure Python without executing or loading target binaries. Bounds checks on section headers, symbol counts, and string tables prevent resource exhaustion on malformed inputs, and CBOM/SARIF integration avoids fabricating source line numbers.

No **Critical** or **High** defects were found. Independent adversarial probing identified **2 Medium** and **2 Low** findings regarding BoringSSL library attribution, sectionless ELFs (`e_shoff == 0`), and stripped-binary visibility when zero detections are emitted.

---

## 2. Prioritized Findings

| ID | Severity | Area | File & Lines | Summary |
| --- | --- | --- | --- | --- |
| **ELF-01** | **Medium** | Library Attribution | `src/pqc_forge/inventory/elf/registry.py:66-190`, `analyzer.py:68-86` | **BoringSSL `EVP_*` misattribution:** Symbols shared by OpenSSL and BoringSSL (`EVP_aes_256_gcm`, `RSA_*`, `SSL_CTX_new`) hardcode `library_hint="OpenSSL/libcrypto"`. In a BoringSSL binary (`DT_NEEDED: libboringssl.so`), `EVP_aes_256_gcm` is attributed to `OpenSSL/libcrypto` instead of `BoringSSL`. |
| **ELF-02** | **Medium** | ELF Parsing | `src/pqc_forge/inventory/elf/parser.py:173` | **Sectionless ELF (`e_shoff == 0`) not parsed via `PT_DYNAMIC`:** Valid `ET_EXEC`/`ET_DYN` binaries with stripped section headers (`e_shoff == 0, e_shnum == 0`) yield `has_dynsym=False` and `needed_libraries=[]` because program headers (`PT_DYNAMIC`) are not parsed, and no `missing-section-headers` diagnostic is emitted. |
| **ELF-03** | **Low** | Diagnostics | `src/pqc_forge/inventory/scanner.py:293-336` | **Stripped-binary note lost on 0 detections:** `stripped_note` is attached only to `ScanFinding.metadata["reduced_coverage"]`. When a stripped ELF binary yields 0 detections, `ScanReport` contains no per-file record that the binary was stripped with reduced coverage. |
| **ELF-04** | **Low** | I/O Efficiency | `src/pqc_forge/inventory/scanner.py:283-288` | **Double file open:** `is_elf_file(path)` opens the file to check 4 magic bytes, and `analyze_elf_file(path)` opens it a second time. |

---

## 3. Reproducible Evidence

Executed via read-only `PYTHONPATH=src python -c "..."`:

- **ELF-01 (BoringSSL misattribution):**
  - Input: Synthetic ELF64 with `DT_NEEDED: libboringssl.so`, `BORINGSSL_bcm_power_on_self_test`, and `EVP_aes_256_gcm`.
  - Observed: `[('BoringSSL', 'libboringssl.so', 'BoringSSL'), ('BoringSSL Crypto Module (generic)', 'BORINGSSL_bcm_power_on_self_test', 'BoringSSL'), ('AES', 'EVP_aes_256_gcm', 'OpenSSL/libcrypto')]`.
  - Expected: `EVP_aes_256_gcm` should defer to detected `DT_NEEDED` (`BoringSSL`) or report `"OpenSSL-compatible/libcrypto"`.

- **ELF-02 (Sectionless ELF `e_shoff=0, e_shnum=0`):**
  - Input: Valid ELF64 header with `e_phoff=64, e_phnum=1, e_shoff=0, e_shnum=0`.
  - Observed: `ElfHeaderInfo(..., stripped=True, has_dynsym=False, has_symtab=False)` with `['stripped-binary']` only.

- **Verified Safe/Correct Controls:**
  - `e_shnum=65535` on a small binary -> `['section-limit', 'truncated-shdr']` (bounded, no crash or OOM).
  - Full pipeline (`scan_project` -> `sarif`, `csv`, `html`, `build_cbom` + `validate_cbom`) -> all renderers succeed and CBOM is valid with `line` omitted and `offset` populated.

---

## 4. Security & Integration Assessment

- **No execution/loading:** `parser.py` and `analyzer.py` use `open(..., "rb")` and `struct.unpack_from()` only.
- **Resource bounds:** `max_file_size_bytes`, `_MAX_SECTIONS = 4096`, `_MAX_SYMBOLS = 100_000`, `_MAX_NEEDED = 1024`, `_MAX_STRTAB_BYTES = 32 MiB`.
- **Symlinks & scan-root safety:** Enforced upstream by `iter_scan_files()`.
- **Backward compatibility:** `ScanConfig.elf_binary = False` restores skipping ELF files as binary; Python AST and regex scanning remain unchanged.

---

## 5. Verification Results

Executed on Windows 11 (Python 3.13.0):

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **253 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **100 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 66 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 6. Recommended Follow-Up (Optional)

1. Resolve `library` in `analyze_elf_bytes()` dynamically from `needed_libraries` when a symbol belongs to the shared OpenSSL/BoringSSL/LibreSSL ABI (`ELF-01`).
2. Emit an explicit `missing-section-headers` diagnostic when `e_shoff == 0` (or parse `PT_DYNAMIC` when section headers are absent) (`ELF-02`).
3. Record stripped-ELF reduced-coverage notes in `ScanReport.limitations` or `ScanReport.skipped`/diagnostics even when 0 detections are emitted (`ELF-03`).
