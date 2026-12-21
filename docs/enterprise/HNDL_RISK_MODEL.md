# Harvest-Now, Decrypt-Later (HNDL) Risk Model

PQC-Forge includes an explainable, qualitative **Harvest-Now, Decrypt-Later (HNDL)** assessment model integrated into the migration engine (`src/pqc_forge/migration/hndl.py`).

## Mosca's inequality

The model evaluates Mosca's inequality for Shor-vulnerable primitives:

$$X + Y > Z$$

where:

- **$X$ (`confidentiality_lifetime_years`)**: Required confidentiality lifetime of the protected data in years.
- **$Y$ (`estimated_migration_years`)**: Estimated time required to migrate the system in years.
- **$Z$ (`quantum_arrival_years`)**: Planning assumption for when a cryptographically relevant quantum computer (CRQC) may become available.

### Epistemic guardrails

- **No invented arrival dates:** `quantum_arrival_estimate_years` defaults to `None` (`unknown`). PQC-Forge never hardcodes or invents a CRQC arrival date.
- **Assumptions vs. facts:** When $Z$ is configured in policy, reports explicitly label it as a `policy-configured` planning assumption, not a scientific prediction.
- **No arbitrary numeric risk scores:** Outputs use qualitative `HndlExposure` levels (`high`, `medium`, `low`, `none`, `unknown`) paired with `mosca_sum_years`, `mosca_margin_years`, `Confidence`, and `uncertainty_notes`.

## Data model fields

Each `HndlAssessment` in `MigrationReport.hndl_assessments` records:

- `data_sensitivity` (`public`, `internal`, `confidential`, `restricted`, `critical-banking`)
- `confidentiality_lifetime_years` ($X$)
- `estimated_migration_years` ($Y$)
- `quantum_arrival_years` ($Z$) and `quantum_arrival_source` (`unknown` or `policy-configured`)
- `current_protection` and `quantum_vulnerability` (`QuantumRisk`)
- `mosca_sum_years`, `mosca_margin_years`, `mosca_exceeded`
- `hndl_exposure` (`HndlExposure`)
- `confidence` (`Confidence`) and `evidence_refs`
- `rationale` and `uncertainty_notes`

## Policy configuration

Configure HNDL parameters in a TOML or YAML migration policy under `[hndl]`:

```toml
schema_version = 1
name = "banking-core-hndl"

[hndl]
data_sensitivity = "critical-banking"
confidentiality_lifetime_years = 15.0
estimated_migration_years = 3.0
quantum_arrival_estimate_years = 10.0

[hndl.context_lifetimes_years]
configuration = 20.0
```

Run the migration assessment:

```bash
pqc-forge migrate assess /path/to/repo --policy banking-policy.toml --format json
```

## Limitations

- HNDL assessments depend on heuristic inventory findings and operator-supplied lifetime estimates.
- Static code scanning cannot prove whether an identified primitive protects long-lived stored data or ephemeral traffic.
- Leaving `quantum_arrival_estimate_years` unset yields `unknown` Mosca resolution unless high data sensitivity and long confidentiality lifetime justify a qualitative warning.
