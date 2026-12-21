# Milestone 01 Remediation Report

**Date:** 2026-12-21
**Source Audit:** `docs/enterprise/MILESTONE_01_INDEPENDENT_AUDIT.md`
**Updated Milestone 01 Verdict:** **PASS** (for Milestone 01 scope; architectural enterprise gaps L-01–L-03 remain out of scope for Milestone 01 and are tracked for future milestones).

---

## 1. Findings and Resolutions

| ID | Severity | Resolution |
| --- | --- | --- |
| **F-01** | **High** | Implemented `_add_migration_components()` in `src/pqc_forge/cbom/builder.py` so `cbom export --from-report` on a `MigrationReport` synthesizes CBOM `cryptographic-asset` components from `hndl_assessments` and `inventory_summary.by_algorithm` with provenance properties (`pqc-forge:source=migration-report`). Explicitly records a limitation when raw `ScanFindings` are absent, or when a legacy `MigrationReport` contains no asset details. |
| **F-02** | **High** | Added classical TLS curves (`prime256v1`, `secp256r1`, `p-256`, `secp384r1`, `p-384`, `secp521r1`, `p-521`), unhyphenated TLS ML-KEM groups (`mlkem512`, `mlkem768`, `mlkem1024`), and hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`) to `_KNOWN_ALGORITHMS` in `src/pqc_forge/cbom/builder.py`. Removed the `else "kem"` fallback in `_add_tls_components()` so unrecognized groups report `primitive="unknown"` with an explicit limitation note. |
| **F-03** | **Medium** | Extended `validate_cbom()` in `src/pqc_forge/cbom/validator.py` to validate `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cipherSuites[].algorithms` against `seen_refs`, while permitting valid CycloneDX BOM-Link URNs (`urn:cdx:<uuid>/<version>#<ref>`). |
| **F-04** | **Medium** | Updated `evaluate_mosca()` in `src/pqc_forge/migration/hndl.py` so `Z == 0.0` (immediate CRQC assumption) or `mosca_margin <= 0.0` (`X + Y == Z`, zero safety margin) for `VULNERABLE_SHOR` primitives classifies `hndl_exposure` as `HndlExposure.HIGH`, while keeping `mosca_exceeded` strictly `X + Y > Z` and PQC primitives as `HndlExposure.NONE`. |
| **F-05** | **Low** | Added `ensure_safe_cli_output_file()` in `src/pqc_forge/util/paths.py` and wired it into `cbom_export` in `src/pqc_forge/cli.py`. Relative paths remain confined to CWD; absolute paths refuse symlink targets and any symlinked ancestor directory. |
| **L-04** | **Low** | Updated `CdxCipherSuite.algorithms` and `CdxCipherSuite.identifiers` in `src/pqc_forge/cbom/models.py` to default to `None` so empty arrays are omitted on serialization. |

---

## 2. Files Changed

- `src/pqc_forge/cbom/builder.py`
- `src/pqc_forge/cbom/models.py`
- `src/pqc_forge/cbom/validator.py`
- `src/pqc_forge/migration/hndl.py`
- `src/pqc_forge/util/paths.py`
- `src/pqc_forge/cli.py`
- `tests/unit/test_cbom.py`
- `tests/unit/test_hndl.py`
- `tests/integration/test_cbom_cli.py`
- `tests/security/test_security.py`

---

## 3. Regression Tests Added

- `tests/unit/test_cbom.py::test_cbom_from_migration_report_with_assets_and_legacy` (F-01)
- `tests/unit/test_cbom.py::test_cbom_tls_group_classification_and_empty_identifiers` (F-02, L-04)
- `tests/unit/test_cbom.py::test_cbom_validator_checks_internal_and_external_refs` (F-03)
- `tests/unit/test_hndl.py::test_mosca_boundary_conditions` (F-04)
- `tests/integration/test_cbom_cli.py::test_cbom_export_from_migration_report_and_path_escape` (F-01, F-05)
- `tests/security/test_security.py::test_cli_output_path_refuses_symlinked_parent_directory` (F-05)

---

## 4. Verification Results

Executed on Windows 11 (Python 3.13.0) after all edits:

| Check | Command | Observed Result |
| --- | --- | --- |
| **Test suite** | `PYTHONPATH=src pytest -q` | **220 passed, 6 skipped** (Windows symlink tests require Developer Mode/elevation), 1 cosmetic `PytestCollectionWarning` on `TestStatus` |
| **Lint** | `python -m ruff check src tests tools benchmarks` | **All checks passed** |
| **Formatting** | `python -m ruff format --check src tests tools benchmarks` | **87 files already formatted** |
| **Type check** | `python -m mypy src/pqc_forge` | **Success: no issues found in 55 source files** |
| **Package build** | `python -m build` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |
| **CLI smoke** | `python -m pqc_forge.cli cbom export examples/sample-project --no-save --output ...` & `cbom validate ... --json` | **Valid CycloneDX 1.6 CBOM** (`10` cryptographic assets, `10` components, `valid: true`, `errors: []`) |

---

## 5. Unresolved Limitations (Out of Milestone 01 Scope)

These architectural items from the independent audit are intentionally deferred to subsequent milestones and mean PQC-Forge is **not** yet a complete banking-production enterprise platform:
- **L-01:** Static discovery remains line-oriented regex without AST call-graphs or binary keystore parsing (`.jks`, `.p12`, `.pfx`).
- **L-02:** HNDL assessments group by `(algorithm, quantum_risk)` rather than per-asset/data-store.
- **L-03:** `validate_cbom()` uses in-package Pydantic/semantic validation rather than upstream `jsonschema` validation against `bom-1.6.schema.json`.
- Windows host skips symlink tests (`test_cli_output_path_refuses_symlinked_parent_directory` and 5 existing symlink tests) when Developer Mode/elevation is absent; Linux CI executes them.
