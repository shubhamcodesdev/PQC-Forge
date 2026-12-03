# Migration guide

This guide explains how to use PQC-Forge to move from classical public-key
cryptography to post-quantum and hybrid deployments.

## 1. Establish inventory evidence

```bash
pqc-forge scan . --format json --output inventory.json
```

Review:

- `findings` — each reference with rule, file/line, algorithm, risk, context,
  and confidence;
- `summary` — counts by algorithm, family, risk, context, and confidence;
- `skipped` — files excluded for size, binary content, symlinks, or limits;
- `limitations` — what the heuristic cannot see.

Inline suppression uses `# pqc-forge: ignore` or
`# pqc-forge: ignore[rule.id]`. Suppressions are recorded with a reason; use
them for test fixtures or intentional legacy code, not to hide production use.

## 2. Understand quantum risk classes

| Risk | Meaning |
| --- | --- |
| `vulnerable-shor` | Public-key algorithms broken by Shor's algorithm (RSA, DSA, DH, ECDH, ECDSA, EdDSA). |
| `weakened-grover` | Symmetric primitives whose effective security is roughly halved; larger keys are the usual response. |
| `pqc` | Post-quantum or hybrid references already present. |
| `unknown` | Context is ambiguous (for example a TLS cipher name without the negotiated group). |

Risk class is not a severity. Severity and priority come from the migration
rubric and any policy overrides.

## 3. Verify implementations

```bash
pqc-forge providers list
pqc-forge lab run -a ml-kem --format json
pqc-forge lab run -a ml-dsa --format json
pqc-forge interop run -a ml-kem -a ml-dsa
pqc-forge fuzz suite -a ml-kem -p ML-KEM-768
```

Treat unsupported or skipped results as open questions, not passes. If you rely
on a system OpenSSL binary, probe it explicitly. If two providers disagree,
capture both reports and investigate before migrating.

## 4. Benchmark in the deployment environment

```bash
pqc-forge benchmark run -a ml-kem -p ML-KEM-768 --format json
pqc-forge benchmark run -a ml-dsa -p ML-DSA-65 --format json
```

Benchmarks are machine-specific. Compare on the hardware class you will deploy,
with the same provider build, and include the environment metadata from the
report in any decision record.

## 5. Assess and prioritize

```bash
pqc-forge migrate assess . --policy policy.toml --format json --output migration.json
```

### Readiness levels

| Level | Meaning |
| --- | --- |
| `not-started` | Classical public-key usage dominates; no meaningful PQC references. |
| `in-progress` | Both classical and PQC references exist, or only partial coverage. |
| `partial` | PQC references cover a substantial share but gaps remain. |
| `advanced` | PQC references dominate and classical exposure is limited. |

Levels are qualitative and heuristic. They are computed from inventory counts
and policy findings, not from exploitability analysis.

### Severity and priority rubric

Findings carry:

- **Severity** — `critical`, `high`, `medium`, `low`, `info`, based on the
  algorithm class, context, and policy requirements.
- **Priority** — `P0` (immediate), `P1` (next), `P2` (planned), `P3`
  (monitor), based on severity, exposure context, and policy overrides.
- **Confidence** — `high`, `medium`, `low`, reflecting the underlying
  heuristic confidence.

The rubric is documented in code and referenced by every finding via
`methodology_ref` (default `docs/migration-guide.md#rubric`). PQC-Forge does
not compute an invented numeric "risk score".

### Policy file

```toml
schema_version = 1
name = "org-baseline"
forbidden_algorithms = ["RSA", "ECDSA"]
required_algorithms = ["ML-KEM", "ML-DSA"]
require_pqc_for_public_key = true
minimum_confidence = 0.35
ignore_contexts = ["documentation"]
```

Supported keys:

| Key | Meaning |
| --- | --- |
| `schema_version` | Must be `1`. |
| `forbidden_algorithms` | Algorithms that must not appear in migrated paths. |
| `required_algorithms` | Algorithms expected to be present. |
| `require_pqc_for_public_key` | Fail when public-key usage has no PQC plan. |
| `minimum_confidence` | Ignore findings below this confidence. |
| `ignore_contexts` | Inventory contexts to exclude. |
| `severity_overrides` | Map category/rule IDs to severity values. |
| `priority_overrides` | Map category/rule IDs to priority values. |

Policy files are strict: unknown keys are rejected.

## 6. Gate CI

```bash
pqc-forge scan . --fail-on high
pqc-forge scan . --fail-on-pqc-missing
pqc-forge migrate assess . --fail-on high --policy policy.toml
```

Exit code `1` means the gate failed. Exit code `3` means the input was invalid;
`5` means security policy refused the operation. Gate failures are distinct
from tool errors so pipelines can react correctly.

SARIF output can be uploaded to code scanning:

```bash
pqc-forge scan . --format sarif --output pqc-forge.sarif
```

## 7. TLS and hybrid rollout

```bash
pqc-forge tls inspect internal-service.example --authorized
```

Confirm:

- the negotiated group is hybrid (for example `X25519MLKEM768`) or PQC;
- the cipher suite and TLS version are acceptable;
- classical fallback is visible and intentional;
- the certificate chain/signature algorithms are understood.

External inspection requires `tls.allow_external = true` and `--authorized`.
Use only on systems you are permitted to test.

## 8. Record and re-run

Reports are versioned JSON. Save them to the local store (default) or export
them:

```bash
pqc-forge results list
pqc-forge report export inventory.json --format html
```

Re-run the same commands after changes and compare inventories, gates, and
benchmark reports. Keep the `limitations` and `skipped` sections in review
records; they prevent overconfidence.

## Common migration patterns

| Current | Near-term | Notes |
| --- | --- | --- |
| RSA key transport | ML-KEM (hybrid first) | Prefer hybrid during transition. |
| ECDH | X25519MLKEM768 or ML-KEM | Depends on protocol/library support. |
| RSA/ECDSA signatures | ML-DSA (or SLH-DSA where appropriate) | Check certificate and protocol support. |
| Ed25519 | ML-DSA | Verify context/domain separation requirements. |
| AES-128 | AES-256 or equivalent | Grover-related margin, not Shor. |
| SHA-256 | SHA-384/SHA-512 where appropriate | Depends on protocol constraints. |

These are engineering starting points, not universal mandates. Validate against
your protocols, threat model, and regulatory requirements.
