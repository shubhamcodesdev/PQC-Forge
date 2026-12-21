# Milestone 01 Independent Adversarial Audit

**Date:** 2026-12-21
**Scope:** CycloneDX 1.6 CBOM (`src/pqc_forge/cbom/`), HNDL Risk Model (`src/pqc_forge/migration/hndl.py`), Migration Integration, CLI (`src/pqc_forge/cli.py`), Tests, and Enterprise Suitability.
**Verdict:** **PASS WITH CONDITIONS**

---

## 1. Executive Summary

Milestone 01 establishes a clean, strongly typed, backward-compatible foundation for CycloneDX 1.6 CBOM export/validation and qualitative HNDL assessment. All 215 unit/integration tests pass (5 skipped on Windows due to symlink privileges), `ruff check`, `ruff format --check`, `mypy --strict`, and `python -m build` all succeed.

However, adversarial inspection and reproduction revealed **5 confirmed defects** (2 High, 2 Medium, 1 Low) and **4 architectural/enterprise limitations** that should be remediated before relying on Milestone 01 in a production banking security assessment.

---

## 2. Prioritized Findings

### Confirmed Defects

| ID | Severity | Area | File & Lines | Summary |
| --- | --- | --- | --- | --- |
| **F-01** | **High** | CBOM Discovery | `src/pqc_forge/cbom/builder.py:644-649`, `733-755` | `cbom export --from-report` on a `MigrationReport` emits `0` cryptographic components and `0` dependencies. |
| **F-02** | **High** | CBOM Semantics | `src/pqc_forge/cbom/builder.py:517-532` | Classical TLS key-exchange groups (e.g., `prime256v1`, `secp384r1`) and hybrid groups (`X25519MLKEM768`) fall back to `primitive="kem"`. |
| **F-03** | **Medium** | CBOM Validation | `src/pqc_forge/cbom/validator.py:127-134` | Validator checks `dependencies` references but ignores dangling `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cipherSuites[].algorithms`. |
| **F-04** | **Medium** | HNDL Boundary | `src/pqc_forge/migration/hndl.py:146-162` | When `Z=0.0` (immediate CRQC assumption) and `X=0.0, Y=0.0`, `X+Y > Z` evaluates `False` (`margin=0.0`), classifying exposure as `medium` instead of `high`. |
| **F-05** | **Low** | CLI Path Safety | `src/pqc_forge/cli.py:997-999` | `cbom export --output` sets `safe_root = output.parent` for absolute paths, allowing writes through a symlinked parent directory (unlike relative paths). |

### Architectural Limitations (Non-Defect Gaps for Banking Production)

| ID | Severity | Area | Summary |
| --- | --- | --- | --- |
| **L-01** | **High** (Enterprise) | Discovery | Inventory-derived CBOMs rely on line-oriented regex (`scanner.py`); binary keystores (`.jks`, `.p12`, `.pfx`), AST call-graphs, and runtime reachability are not yet covered. |
| **L-02** | **Medium** (Enterprise) | HNDL Granularity | `assess_hndl()` groups by `(algorithm, quantum_risk)` rather than per-asset/data-store, so a single algorithm used in both high-sensitivity and low-sensitivity contexts inherits the maximum lifetime. |
| **L-03** | **Medium** (Compliance) | Schema Validation | `validate_cbom()` uses in-package Pydantic/semantic checks rather than validating against the official `bom-1.6.schema.json` via `jsonschema`. |
| **L-04** | **Low** (Serialization) | CBOM Payload | `CdxCipherSuite.identifiers` defaults to `[]` (`src/pqc_forge/cbom/models.py:153`), emitting empty `"identifiers": []` arrays when omitted. |

---

## 3. Reproducible Evidence for Confirmed Defects

### F-01: `MigrationReport` produces an empty CBOM (`components: []`)
- **Cause:** `MigrationReport` stores `inventory_summary` and `findings: list[MigrationFinding]`, not raw `ScanFinding`s. `build_cbom(migration_report=...)` only reads `target`, `timestamp`, `readiness`, `hndl_summary`, and `limitations`.
- **Reproduction:**
  ```text
  $ PYTHONPATH=src python -c "from pqc_forge.cbom import build_cbom; from pqc_forge.models import MigrationReport; mig = MigrationReport(tool={'name':'pqc-forge','version':'0.1.0'}, timestamp='2026-12-05T00:00:00Z', platform={}, target='/bank'); print('components:', len(build_cbom(migration_report=mig).to_cdx_dict()['components']))"
  components: 0
  ```

### F-02: Classical ECDHE group `prime256v1` misclassified as `primitive: "kem"`
- **Cause:** `tls_report.key_exchange_group` uses `spec.primitive if spec.primitive != "unknown" else "kem"`, and `prime256v1` / `secp384r1` / `X25519MLKEM768` are absent from `_KNOWN_ALGORITHMS`.
- **Reproduction:**
  ```text
  $ PYTHONPATH=src python -c "from pqc_forge.cbom import build_cbom; from pqc_forge.models import TlsReport; tls = TlsReport(tool={'name':'pqc-forge','version':'0.1.0'}, timestamp='2026-12-05T00:00:00Z', platform={}, target='bank.local', port=443, authorized=True, connected=True, key_exchange_group='prime256v1'); cbom = build_cbom(tls_report=tls).to_cdx_dict(); print([c for c in cbom['components'] if c['name']=='prime256v1'][0]['cryptoProperties']['algorithmProperties']['primitive'])"
  kem
  ```

### F-03: Dangling `signatureAlgorithmRef` passes `validate_cbom()`
- **Cause:** `validate_cbom()` only validates `doc.dependencies` (`ref` and `dependsOn`) against `seen_refs`, not internal `cryptoProperties` `*Ref` fields.
- **Reproduction:**
  ```text
  $ PYTHONPATH=src python -c "from pqc_forge.cbom import validate_cbom; bad={'bomFormat':'CycloneDX','specVersion':'1.6','serialNumber':'urn:uuid:11111111-1111-4111-8111-111111111111','version':1,'metadata':{'timestamp':'2026-12-05T00:00:00Z'},'components':[{'type':'cryptographic-asset','bom-ref':'cert:1','name':'c','cryptoProperties':{'assetType':'certificate','certificateProperties':{'signatureAlgorithmRef':'nonexistent:alg'}}}]}; print(validate_cbom(bad).valid)"
  True
  ```

### F-04: Mosca boundary `Z=0.0, X=0.0, Y=0.0` yields `medium`
- **Cause:** `mosca_exceeded = mosca_sum > z` (`0.0 > 0.0` is `False`), falling through to `mosca_margin <= 2.0` -> `HndlExposure.MEDIUM`, even though `Z=0.0` implies zero remaining quantum-safe margin.
- **Reproduction:**
  ```text
  $ PYTHONPATH=src python -c "from pqc_forge.migration.hndl import evaluate_mosca; from pqc_forge.models import QuantumRisk, SensitivityLevel; print(evaluate_mosca(quantum_risk=QuantumRisk.VULNERABLE_SHOR, confidentiality_lifetime_years=0.0, estimated_migration_years=0.0, quantum_arrival_years=0.0, data_sensitivity=SensitivityLevel.CRITICAL_BANKING)[1:4])"
  (0.0, False, <HndlExposure.MEDIUM: 'medium'>)
  ```

---

## 4. Regression & Quality Verification

Executed on Windows 11 (Python 3.13.0) with `PYTHONPATH=src`:
- `pytest -q`: **215 passed, 5 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` on `TestStatus`.
- `python -m ruff check src tests tools benchmarks`: **All checks passed**.
- `python -m ruff format --check src tests tools benchmarks`: **87 files already formatted**.
- `python -m mypy src/pqc_forge`: **Success: no issues found in 55 source files**.

### Key Untested Scenarios Identified
- `cbom export --from-report` with a `MigrationReport` and a `TlsReport` (only `ScanReport` was tested via CLI).
- `validate_cbom()` with dangling `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cipherSuites[].algorithms`.
- `build_cbom(tls_report=...)` with classical `prime256v1` / `secp384r1` key-exchange groups.
- `evaluate_mosca()` boundary conditions (`Z=0.0`, `X+Y == Z`, `X=0.0`).

---

## 5. Narrowly Scoped Remediation Plan

1. **Fix F-01 (`builder.py` / `cli.py`):** Either reject `MigrationReport` alone in `cbom_from_report_dict()` with a clear `ValidationError` instructing the user to pass an inventory/TLS report (or accept `--scan-report` alongside `--migration-report`), or synthesize migration-level components clearly.
2. **Fix F-02 (`builder.py`):** Add `prime256v1`, `secp384r1`, `secp521r1` (`primitive="key-agree"`, `nist_pqc_level=0`) and `X25519MLKEM768` / `SecP256r1MLKEM768` (`primitive="combiner"`) to `_KNOWN_ALGORITHMS`, and default unknown TLS key-exchange groups to `"unknown"` instead of `"kem"`.
3. **Fix F-03 (`validator.py`):** Validate `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cipherSuites[].algorithms` against `seen_refs`.
4. **Fix F-04 (`hndl.py`):** Treat `z <= 0.0` (or `mosca_margin <= 0.0` when `z == 0.0`) for `VULNERABLE_SHOR` primitives as `HndlExposure.HIGH`.
5. **Fix F-05 (`cli.py`) & L-04 (`cbom/models.py`):** Use `write_report`-style symlink checks on parent/target for absolute paths, and make `CdxCipherSuite.identifiers`/`algorithms` `None` when empty.
6. **Add regression tests** covering all 5 fixes.
