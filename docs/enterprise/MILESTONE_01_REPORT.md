# Milestone 01 Report — Standardized CBOM + HNDL Risk Model

**Date:** 2026-12-21
**Scope:** CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) + Harvest-Now, Decrypt-Later (HNDL) Risk Model

---

## 1. Implemented Features

### CycloneDX 1.6 CBOM (`src/pqc_forge/cbom/`)
- **Specification Alignment:** Implements CycloneDX 1.6 (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `$schema: "http://cyclonedx.org/schema/bom-1.6.schema.json"`).
- **Asset Coverage:** Converts `ScanReport`, `TlsReport`, and `MigrationReport` into `cryptographic-asset` components (`algorithm`, `protocol`, `certificate`, `related-crypto-material`) and `library` dependency components, with `evidence.occurrences` provenance and `dependencies` links.
- **Deterministic Export:** Produces deterministic `bom-ref`s, sorted components/occurrences/dependencies, and UUIDv5 `serialNumber` when `--deterministic` is enabled.
- **No Fabrication:** Unrecognized/custom algorithms emit `primitive: "unknown"` without invented OIDs, key sizes, or `nistQuantumSecurityLevel` values. Limitations are preserved in `metadata.properties`.
- **Validation:** Built-in CycloneDX 1.6 structural and semantic validator (`validate_cbom`, `validate_cbom_or_raise`) checking `bomFormat`, `specVersion`, `serialNumber` URN UUID format, `bom-ref` uniqueness, `cryptoProperties` sub-block consistency, OID format, and `dependencies` referential integrity.

### HNDL Risk Model (`src/pqc_forge/migration/hndl.py`)
- **Data Model:** Added `SensitivityLevel`, `HndlExposure`, and `HndlAssessment` to `src/pqc_forge/models.py`.
- **Mosca's Inequality ($X + Y > Z$):** Evaluates confidentiality lifetime ($X$), migration duration ($Y$), and optional policy-configured quantum arrival horizon ($Z$).
- **Epistemic Guardrails:** $Z$ defaults to `None` (`unknown`) and is never invented; policy-configured $Z$ is explicitly labeled `policy-configured` as a planning assumption; no arbitrary numeric risk scores are generated.
- **Migration Integration:** Extended `MigrationPolicy` with optional `[hndl]` (`HndlPolicyConfig`) and integrated `assess_hndl()` into `assess_project()` while preserving all existing P0/P1/P2/P3 findings and readiness rubrics.

### CLI Commands (`src/pqc_forge/cli.py`)
- `pqc-forge cbom export <target>` (supports directory scanning or `--from-report` for `inventory`/`tls`/`migration` JSON reports, `--output`, `--deterministic/--no-deterministic`, `--pretty/--compact`, `--validate/--no-validate`).
- `pqc-forge cbom validate <input_path>` (supports `--json`, returning exit code `0` for valid or `3` for `VALIDATION_FAILED`).

---

## 2. Modified and Created Files

### Created
- `src/pqc_forge/cbom/__init__.py`
- `src/pqc_forge/cbom/models.py`
- `src/pqc_forge/cbom/builder.py`
- `src/pqc_forge/cbom/validator.py`
- `src/pqc_forge/migration/hndl.py`
- `tests/unit/test_cbom.py`
- `tests/unit/test_hndl.py`
- `tests/integration/test_cbom_cli.py`
- `docs/enterprise/CBOM.md`
- `docs/enterprise/HNDL_RISK_MODEL.md`
- `docs/enterprise/MILESTONE_01_REPORT.md`

### Modified
- `src/pqc_forge/models.py` (added `SensitivityLevel`, `HndlExposure`, `HndlAssessment`, and optional `hndl_assessments`/`hndl_summary` fields on `MigrationReport`)
- `src/pqc_forge/migration/policies.py` (added `HndlPolicyConfig` and optional `hndl` field on `MigrationPolicy`)
- `src/pqc_forge/migration/assessor.py` (integrated `assess_hndl`)
- `src/pqc_forge/migration/__init__.py` (exported HNDL APIs)
- `src/pqc_forge/cli.py` (added `cbom` subcommand group)
- `mkdocs.yml` (linked new enterprise docs)

---

## 3. Verification Results

All checks were executed after the final code edits on Windows 11 (Python 3.13.0):

| Check | Command | Observed Result |
| --- | --- | --- |
| **Test suite** | `PYTHONPATH=src pytest -q` | **215 passed, 5 skipped** (Windows symlink tests require Developer Mode/elevation), 1 cosmetic `PytestCollectionWarning` on `TestStatus` |
| **Lint** | `python -m ruff check src tests tools benchmarks` | **All checks passed** |
| **Formatting** | `python -m ruff format --check src tests tools benchmarks` | **87 files already formatted** |
| **Type check** | `python -m mypy src/pqc_forge` | **Success: no issues found in 55 source files** |
| **Packaging** | `python -m build` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |
| **CLI execution** | `python -m pqc_forge.cli cbom export examples/sample-project --no-save --output ...` & `cbom validate ... --json` | **Valid CycloneDX 1.6 CBOM** (`10` cryptographic assets, `10` components, `valid: true`, `errors: []`) |

---

## 4. Schema Compatibility

- Existing `ScanReport` (`schema_version = "1.0"`) and `MigrationReport` (`schema_version = "1.0"`) remain backward compatible.
- New fields on `MigrationReport` (`hndl_assessments`, `hndl_summary`) and `MigrationPolicy` (`hndl`) have defaults, so legacy JSON reports and legacy policy files validate without modification.
- All existing tests and CLI commands remain unchanged in behavior.

---

## 5. Known Limitations and Remaining Work

- **Validator scope:** CycloneDX 1.6 validation is implemented in-package without `jsonschema` as a runtime dependency; if full upstream JSON Schema draft-07 validation against `bom-1.6.schema.json` is required in CI, an optional `jsonschema` check can be added later.
- **Discovery depth:** CBOM assets from `ScanReport` inherit the line-oriented regex scanner's limitations (no AST/call-graph reachability or binary keystore parsing yet).
- **Remaining enterprise milestones:** AST/structured code and artifact scanning (`.jks`, `.p12`, `.pem`), PKCS#11/HSM/KMS providers, fleet TLS/mTLS scanning, and regulatory compliance mapping (CNSA 2.0, NIST IR 8547, DORA, PCI-DSS).
