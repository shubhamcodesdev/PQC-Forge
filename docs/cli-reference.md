# CLI reference

```text
pqc-forge [--config PATH] [--verbose|--quiet] [--version] COMMAND ...
```

Global options:

| Option | Meaning |
| --- | --- |
| `--config`, `-c` | Explicit TOML configuration file. |
| `--verbose`, `-v` | Debug logging. |
| `--quiet`, `-q` | Suppress informational output. |
| `--version` | Print the version and exit. |

All report-producing commands accept `--format/-f` (`terminal`, `json`,
`html`, `sarif`, `csv`), `--output/-o PATH`, and most accept `--no-save` to
skip the local SQLite store.

When `--output` is given without `--format`, the format is inferred from the
file extension (`.json`, `.html`, `.sarif`, `.csv`); otherwise the configured
default is used.

## Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `OK` | Success. |
| 1 | `FAILURE` | A CI gate failed or a report contained failures. |
| 2 | `USAGE` | Invalid command-line usage or configuration. |
| 3 | `VALIDATION_FAILED` | Input, report, policy, or parameter validation failed. |
| 4 | `UNSUPPORTED` | Provider or algorithm capability is unavailable. |
| 5 | `SECURITY_REFUSED` | Safety or authorization policy refused the operation. |
| 6 | `NETWORK_ERROR` | A network operation failed. |
| 7 | `TIMEOUT` | An operation exceeded its timeout. |

Scripts may rely on these values.

## Environment

| Command | Description |
| --- | --- |
| `version` | Print the version. |
| `doctor [--json]` | Check Python, writable directories, storage, providers, bundled vectors, and optional features. Exit `0` for `ok`/`warn`. |

## Inventory

### `scan [TARGET]`

Heuristic scan of a directory. Defaults to `.`.

```bash
pqc-forge scan . --format json --output inventory.json
pqc-forge scan . --fail-on high
pqc-forge scan . --fail-on-pqc-missing
```

| Option | Meaning |
| --- | --- |
| `--format`, `-f` | Output format. |
| `--output`, `-o` | Write the report to a file. |
| `--fail-on` | Gate: `none`, `info`, `low`, `medium`, `high`, `critical`. |
| `--fail-on-pqc-missing` | Fail when classical references exist without any PQC reference. |
| `--no-save` | Do not persist the report. |

The short aliases `pqc-forge inventory scan` and the top-level `scan` are
equivalent.

Findings carry a rule ID, algorithm family/class, quantum risk, context,
confidence, and redacted evidence. Inline `# pqc-forge: ignore` (or
`pqc-forge: ignore[rule]`) suppresses a line; suppressions are counted and
reasoned.

## Test laboratory

### `lab kat`

Run curated official known-answer tests.

```bash
pqc-forge lab kat -a ml-kem -p ML-KEM-768 --format json
```

Options: `--algorithm/-a` (required), `--parameter-set/-p` (repeatable),
`--provider`, `--format`, `--output`, `--no-save`.

Untrusted vector operations run in a persistent worker process by default when
the provider can be reconstructed by name (`lab.process_isolation = true`). A
timeout or crash kills the worker process tree and the next case starts a fresh
worker. If isolation is disabled or unavailable, the report records that the
fallback thread timeout cannot forcibly terminate a stuck native call.

### `lab functional`

Self-consistency and negative-input tests: round trips, tampered ciphertext
and signatures, invalid public keys, context binding, empty messages.

```bash
pqc-forge lab functional -a ml-dsa
```

### `lab run`

Run KAT and functional tests together. When `--output` is supplied, files are
written as `<stem>-kat.<ext>` and `<stem>-functional.<ext>` so results do not
overwrite each other.

```bash
pqc-forge lab run -a ml-kem --output lab.json
```

## Interoperability

### `interop run`

Build a matrix of producer/consumer cells across every available provider.

```bash
pqc-forge interop run -a ml-kem -a ml-dsa
pqc-forge interop run -a ml-kem -p ML-KEM-768
```

Options: `--algorithm/-a` (repeatable), `--parameter-set/-p` (repeatable),
`--format`, `--output`, `--no-save`.

When fewer than two independent providers are available, the report states
that the matrix is self-interoperability and **not independent validation**.
`cryptography` and the OpenSSL CLI provider are reported as `shared-backend`
because they share OpenSSL libcrypto and key-conversion paths.

## Adversarial testing

### `fuzz suite`

Deterministic malformed-input suite.

```bash
pqc-forge fuzz suite -a ml-kem -p ML-KEM-768
```

Malformed operations run in a separate worker process by default. A timeout or
crash kills the worker process tree and the next operation starts a fresh
worker. Disable with `adversarial.process_isolation = false`; the report then
records the thread-fallback limitation.

### `fuzz run`

Seeded mutational fuzzing.

```bash
pqc-forge fuzz run -a ml-kem -p ML-KEM-768 -n 1000 --seed 42
pqc-forge fuzz run -a ml-dsa -p ML-DSA-44 --operation verify -n 500
pqc-forge fuzz run -a ml-kem -p ML-KEM-768 --engine atheris
```

Options: `--operation` (`decapsulate` for ML-KEM, `verify` for signatures),
`--iterations/-n`, `--seed`, `--engine` (`builtin` or `atheris`). Atheris must
be installed and is Linux-only; otherwise the command returns exit code `4`.

Reproducibility: the same seed, provider, and iteration count produce the same
artifact hashes. Timeouts and findings cause exit code `1`.

## Benchmarks

### `benchmark run`

```bash
pqc-forge benchmark run -a ml-kem -p ML-KEM-768
pqc-forge benchmark run -a ml-dsa -p ML-DSA-65 --format csv --output bench.csv
```

Options: `--algorithm/-a`, `--parameter-set/-p` (repeatable), `--provider`,
`--format`, `--output`, `--no-save`.

Reports include warmup/trial counts, median, mean, standard deviation, p90,
p95, p99, IQR outlier counts, key/ciphertext/signature sizes, and environment
metadata. Timings are machine-specific and are not a security claim.

## TLS / hybrid analyzer

### `tls inspect TARGET`

Read-only inspection of a TLS endpoint.

```bash
# Local endpoint: no authorization flag needed.
pqc-forge tls inspect 127.0.0.1 --port 8443

# External endpoint: opt in and confirm authorization.
pqc-forge tls inspect example.com --port 443 --authorized
```

| Option | Meaning |
| --- | --- |
| `--port` | TCP port (default 443). |
| `--authorized` | Confirm you are permitted to test the target. |
| `--format`, `--output` | Report destination. |
| `--no-save` | Do not persist. |

External targets require **both** `tls.allow_external = true` in configuration
and `--authorized`. Only loopback targets are allowed without the flag.
Certificate parsing, negotiated TLS version/cipher/group, and hybrid/PQC
classification are reported. The tool does not perform hostname validation as
a browser would; see [Limitations](limitations.md).

## Migration assessment

### `migrate assess [TARGET]`

Inventory plus policy-driven, rubric-based readiness assessment.

```bash
pqc-forge migrate assess . --policy policy.toml --format json
pqc-forge migrate assess . --fail-on high
```

Options: `--policy`, `--format`, `--output`, `--fail-on`, `--no-save`. The
top-level alias `pqc-forge assess` is equivalent.

Readiness levels are qualitative (`not-started`, `in-progress`, `partial`,
`advanced`). Findings carry severity, priority (`P0`–`P3`), confidence, a
methodology reference, and evidence references. No numeric risk score is
invented.

## Reports

### `report schema`

Write JSON Schemas for every report type.

```bash
pqc-forge report schema --output schemas/
```

### `report validate INPUT`

Validate a JSON report against its versioned schema.

```bash
pqc-forge report validate inventory.json
```

### `report render INPUT`

Render an existing JSON report.

```bash
pqc-forge report render inventory.json --format html --output inventory.html
```

SARIF rendering is available for inventory and migration reports.

### `report export INPUT`

Like `render`, but chooses a deterministic default filename when `--output` is
omitted. Default format is `html`.

## Result store

Reports are stored as versioned JSON in a local SQLite database
(`storage.path`). Payloads containing private-key markers are refused.

```bash
pqc-forge results list --limit 10
pqc-forge results list --type inventory --json
pqc-forge results show <run_id>
pqc-forge results delete <run_id> --yes
```

`results list` fails with exit code `1` when persistence is disabled.

## Providers

```bash
pqc-forge providers list
pqc-forge providers list --json
pqc-forge providers probe cryptography
```

`probe` prints the provider's actual probed capabilities as JSON, including
the backend/build information and any error explaining unavailability.

## Vectors

```bash
pqc-forge vectors list
pqc-forge vectors list --json
pqc-forge vectors import prompt.json expected.json \
  --name "ML-KEM keyGen" \
  --output vectors/ml-kem-keygen.json \
  --source "NIST ACVP-Server" \
  --url "https://github.com/usnistgov/ACVP-Server" \
  --revision "<pinned-commit>"
```

The importer preserves values byte-for-byte, records SHA-256 hashes of the
source files, and reports skipped groups. It never synthesizes vectors.

## Configuration commands

```bash
pqc-forge config init [PATH] [--force]
pqc-forge config show
pqc-forge config validate [PATH]
```
