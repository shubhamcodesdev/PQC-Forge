# Milestone 01 Remediation Verification Report

**Date:** 2026-12-21
**Reviewed Documents:** `docs/enterprise/MILESTONE_01_INDEPENDENT_AUDIT.md`, `docs/enterprise/MILESTONE_01_REMEDIATION_REPORT.md`
**Verdict:** **VERIFIED WITH CONDITIONS**

---

## 1. Per-Finding Verification

| ID | Status | Verification Summary |
| --- | --- | --- |
| **F-01** (`MigrationReport` CBOM export) | **Verified** | `_add_migration_components()` in `src/pqc_forge/cbom/builder.py` synthesizes `cryptographic-asset` components from `hndl_assessments` and `inventory_summary.by_algorithm`, deduplicates via `seen_algorithms`, tags `pqc-forge:source=migration-report`, and emits explicit limitation notes when raw `ScanFindings` are absent or when a legacy `MigrationReport` has no asset details. Tested in `test_cbom_from_migration_report_with_assets_and_legacy` and `test_cbom_export_from_migration_report_and_path_escape`. |
| **F-02** (TLS group classification) | **Verified** | `_KNOWN_ALGORITHMS` in `src/pqc_forge/cbom/builder.py` now maps classical curves (`prime256v1`, `secp256r1`, `p-256`, `secp384r1`, `p-384`, `secp521r1`, `p-521`) to `primitive="key-agree"` (`nistQuantumSecurityLevel=0`), unhyphenated `mlkem*` groups to `primitive="kem"`, and hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`) to `primitive="combiner"`. Unknown groups fall back to `primitive="unknown"` with an explicit limitation note. |
| **F-03** (CBOM internal references) | **Verified** | `validate_cbom()` in `src/pqc_forge/cbom/validator.py` validates `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `cipherSuites[].algorithms`, and `dependencies.dependsOn` via `_is_valid_ref()` (allowing local `seen_refs` and CycloneDX BOM-Link URNs `urn:cdx:<uuid>/<version>#<ref>`), while `dependencies.ref` must exist in `seen_refs`. |
| **F-04** (HNDL Mosca boundaries) | **Verified** | `evaluate_mosca()` in `src/pqc_forge/migration/hndl.py` keeps `mosca_exceeded` strictly `X + Y > Z`, classifies `Z == 0.0` or `mosca_margin <= 0.0` (`X + Y == Z`) for `VULNERABLE_SHOR` primitives as `HndlExposure.HIGH`, classifies `PQC`/`NOT_QUANTUM_VULNERABLE` as `HndlExposure.NONE` even at `Z=0.0`, and preserves `UNKNOWN` when `Z` or lifetimes are absent. |
| **F-05** (CLI output path security) | **Verified by inspection (runtime symlink test skipped on Windows)** | `ensure_safe_cli_output_file()` in `src/pqc_forge/util/paths.py` confines relative paths to CWD and checks normalized absolute paths and all parent ancestors for `.is_symlink()`. Relative path escape is verified at runtime (`test_cbom_export_from_migration_report_and_path_escape`), while `test_cli_output_path_refuses_symlinked_parent_directory` skipped on Windows due to lack of symlink privileges. Non-atomic check-then-write (`is_symlink()` before `write_text()`) is a minor TOCTOU limitation inherent to standard `Path.write_text()`. |
| **L-04** (Empty `identifiers`) | **Verified** | `CdxCipherSuite.algorithms` and `CdxCipherSuite.identifiers` in `src/pqc_forge/cbom/models.py` default to `None` and are omitted by `exclude_none=True` when unset. |

---

## 2. Git Diff & Quality Gate Results

Inspected `git diff src/` — all changes are narrowly scoped to `cbom/`, `migration/hndl.py`, `util/paths.py`, `cli.py`, `models.py`, and `migration/policies.py`. No unrelated modules or Milestone 02 work were introduced.

| Check | Command | Observed Result |
| --- | --- | --- |
| **Test suite** | `PYTHONPATH=src pytest -q` | **220 passed, 6 skipped** (6 Windows symlink tests), 1 cosmetic `PytestCollectionWarning` on `TestStatus` |
| **Lint** | `python -m ruff check src tests tools benchmarks` | **All checks passed** |
| **Formatting** | `python -m ruff format --check src tests tools benchmarks` | **87 files already formatted** |
| **Type check** | `python -m mypy src/pqc_forge` | **Success: no issues found in 55 source files** |
| **Package build** | `python -m build` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 3. Minor Untested Scenarios & Conditions

- **Condition for full F-05 sign-off:** Run `pytest tests/security/test_security.py` on Linux CI (or Windows with Developer Mode/elevation) so `test_cli_output_path_refuses_symlinked_parent_directory` executes rather than skipping.
- **Minor untested cases:**
  - `MigrationReport` CBOM export containing a `TLS` protocol entry in `hndl_assessments` / `inventory_summary.by_algorithm`.
  - `CdxCipherSuite` with populated `identifiers` (only empty omission was explicitly asserted).
  - Non-atomic TOCTOU window between `ensure_safe_cli_output_file()` and `write_text()` (low risk for local CLI usage).
