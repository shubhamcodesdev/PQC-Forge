# PQC-Forge

**Post-Quantum Cryptography Engineering & Assurance Platform**

PQC-Forge is a local-first toolkit for finding post-quantum cryptography
(PQC) exposure, exercising real implementations, checking interoperability,
fuzzing inputs, benchmarking, inspecting TLS, and planning migration. It
combines a heuristic inventory engine with a provider-agnostic test
laboratory that executes actual cryptography through mature libraries.

PQC-Forge does **not** implement cryptographic primitives itself. It never
invents test vectors, never reports a capability it has not probed, and never
uploads source code, keys, or reports anywhere.

> **Status: beta (0.1.0).** The tool is suitable for engineering evaluation and
> internal assurance workflows. It is not a validated cryptographic module, a
> certification product, or a substitute for a professional security review.
> See [Limitations](docs/limitations.md) before relying on results.

## Why

Organizations need to answer four practical questions:

1. Where are classical public-key algorithms used, and where is PQC already present?
2. Do the PQC implementations we depend on actually work and agree with each other?
3. How do they behave under malformed or adversarial input?
4. What should we migrate first, and what evidence supports that prioritization?

PQC-Forge answers those questions with reproducible commands, versioned JSON
reports, and honest machine-readable limitations.

## Features

| Area | What it does |
| --- | --- |
| **Inventory** | Heuristic, evidence-backed scan of source, configuration, CI, container, dependency, and infrastructure files for classical, PQC, and hybrid references. Inline suppression, secret redaction, file/size/finding limits. |
| **PQC Test Lab** | Known-answer tests from curated official NIST ACVP vectors with SHA-256 provenance, plus functional round-trip and negative-input tests. Untrusted vector operations run in a persistent worker process by default. |
| **Providers** | Dynamic capability probing for `cryptography` (ML-KEM-768/1024, ML-DSA-44/65/87), optional OpenSSL 3.5+ CLI, and optional liboqs-python. Unavailable providers degrade gracefully. |
| **Interoperability** | Cross-provider and self-interoperability matrix with per-cell `independent`/`shared-backend`/`self` classification; never claims independence when implementations share a backend. |
| **Adversarial testing** | Deterministic malformed-input suite and seeded mutational fuzzing with reproducible artifacts, run in a process-isolated worker that is killed and restarted after a timeout or crash. Optional Atheris integration when installed. |
| **Benchmarks** | Warmup/trial statistics, median/p90/p95/p99, IQR outlier removal, environment metadata, optional memory measurement. |
| **TLS/Hybrid analyzer** | Authorized, opt-in TLS inspection with certificate parsing, negotiated group/cipher capture, and honest hybrid/PQC classification. |
| **Migration assessment** | Policy-driven, rubric-based readiness and priority findings. No invented numeric risk scores. |
| **Reporting** | Versioned JSON, HTML, SARIF 2.1.0, CSV, terminal output; schema export and validation; local SQLite result history. CSV formula injection is neutralized and terminal output strips control characters. |

## Install

Requires Python 3.11 or newer.

```bash
python -m pip install -e ".[dev]"
```

Optional extras:

```bash
python -m pip install -e ".[liboqs]"   # liboqs-python provider
python -m pip install -e ".[fuzz]"     # Atheris (Linux)
```

The `cryptography` package is the primary provider. It ships with an
OpenSSL-backed backend and exposes PQC algorithms in recent releases. OpenSSL
CLI and liboqs are discovered dynamically; if unavailable, PQC-Forge says so
rather than guessing.

## Quick start

```bash
# Check the local environment and probed capabilities.
pqc-forge doctor

# Scan a repository. Writes JSON, HTML, SARIF, or CSV.
pqc-forge scan . --format json --output inventory.json

# Run official known-answer and functional tests.
pqc-forge lab run -a ml-kem --format json --output lab.json

# Exercise malformed inputs.
pqc-forge fuzz suite -a ml-kem -p ML-KEM-768

# Compare every available provider.
pqc-forge interop run -a ml-kem -a ml-dsa

# Benchmark a parameter set.
pqc-forge benchmark run -a ml-kem -p ML-KEM-768 --format json

# Assess migration readiness with a policy.
pqc-forge migrate assess . --policy policy.toml --format json

# Inspect an authorized TLS endpoint (external targets are opt-in).
pqc-forge tls inspect example.com --authorized --format json
```

Run `pqc-forge --help` or read the [CLI reference](docs/cli-reference.md) for
every command and exit code.

## Example output

```text
+-------------------------- Cryptographic inventory --------------------------+
| 28 active findings across 4 files                                           |
| PQC references: 4  Classical references: 24  Hybrid: 2                      |
+-----------------------------------------------------------------------------+
```

Reports contain the target, tool/platform metadata, evidence excerpts, and a
`limitations` array. Treat the limitations as part of the result.

## Safety model

- External TLS inspection is **disabled by default**. It requires both
  configuration (`tls.allow_external = true`) and explicit `--authorized`.
- Reports are redacted for private-key blocks and common secret assignments.
  The local store additionally refuses payloads containing private-key markers.
- File traversal does not follow symlinks by default, honours excluded
  directories and globs, skips binary and oversized files, and enforces file
  and finding limits.
- All processing is local. There are no telemetry or upload features.
- Adversarial testing is local only: malformed inputs run in a local worker
  process, and PQC-Forge does not attack remote systems.

See [Security](SECURITY.md) and [Threat model](docs/threat-model.md).

## Supported environment

| Component | Status in this repository |
| --- | --- |
| `cryptography` provider | Verified for ML-KEM-768/1024 and ML-DSA-44/65/87 |
| ML-KEM-512 | Not available in the current `cryptography` build; the OpenSSL CLI provider exposes it when the binary supports it |
| SLH-DSA | Detected only if the backend exposes it; not available in the current `cryptography` build |
| OpenSSL CLI provider | Implemented, round-trip probed; requires OpenSSL 3.5+ with PQC support |
| liboqs provider | Implemented, optional; marked as a research provider, not validated |
| Atheris engine | Optional; Linux only |
| Hypothesis tests | Included; skip cleanly when Hypothesis is absent |

## Test vectors

Bundled vectors are curated from the official NIST ACVP-Server repository at a
pinned commit. Every file records its source, URL, revision, retrieval time,
and SHA-256. Unsupported groups are skipped and reported; they are never
fabricated or silently dropped. See [Test vectors](docs/test-vectors.md).

## Development

```bash
python -m pytest
python -m ruff check src tests tools benchmarks
python -m ruff format --check src tests tools benchmarks
python -m mypy src/pqc_forge
```

`DEVELOPMENT_STATUS.md` records what is implemented, what was verified in the
current environment, and what remains limited.

## Documentation

- [Installation](docs/installation.md)
- [CLI reference](docs/cli-reference.md)
- [Architecture](docs/architecture.md)
- [Providers](docs/providers.md)
- [Test vectors](docs/test-vectors.md)
- [Migration guide](docs/migration-guide.md)
- [Benchmarks](docs/benchmarks.md)
- [Threat model](docs/threat-model.md)
- [Limitations](docs/limitations.md)
- [Development](docs/development.md)

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and
the [Code of Conduct](CODE_OF_CONDUCT.md). Security reports should follow
[SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

PQC-Forge is an independent project and is not affiliated with NIST, the
OpenSSL project, or the Open Quantum Safe project.
