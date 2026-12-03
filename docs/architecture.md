# Architecture

PQC-Forge is a modular monolith. Every subsystem is a Python package with a
small, explicit interface; the CLI is one client of the same core used by
tests and integrations. No cryptographic primitive is implemented in this
repository.

```text
CLI (Typer)
  └── core (context, jobs, gates, orchestration)
        ├── inventory   heuristic static analysis
        ├── lab         vectors, KAT, functional tests
        ├── interop     provider cross-product matrix
        ├── adversarial deterministic suite + fuzzing
        ├── benchmark   timing statistics
        ├── tls         certificate + endpoint inspection
        ├── migration   policies, rubric, readiness
        ├── reporting   JSON/HTML/SARIF/CSV/terminal
        ├── storage     local SQLite history
        └── providers   discovery + capability probing
              ├── cryptography provider
              ├── OpenSSL CLI provider (optional)
              └── liboqs provider (optional)
```

## Design rules

1. **Probe, never assume.** A parameter set is advertised only after a real
   round trip succeeds. Version strings are not evidence of capability.
2. **No invented cryptography.** Test values come from authoritative sources
   or from a live provider. Unsupported operations are reported as
   `unsupported` or `skipped`, never as passes.
3. **Evidence first.** Inventory findings carry the rule, file, line, column,
   redacted evidence, context, and confidence. Migration findings reference
   inventory evidence and a methodology anchor.
4. **Local by default.** No uploads or telemetry. External TLS inspection is
   denied unless explicitly enabled and authorized.
5. **Bounded work.** File sizes, file counts, finding counts, timeouts, fuzz
   iterations, and certificate chain depth all have configurable limits.
6. **Honest reports.** Every report has `limitations`; errors are surfaced
   rather than swallowed.

## Modules

### `core`

- `context.py` loads configuration, probes providers, opens the result store,
  and exposes `save()`. It is the dependency-injection container for commands.
- `jobs.py` runs bounded work with consistent error mapping.
- `policy.py` evaluates scan and migration gates.
- `orchestrator.py` composes subsystems for CLI and integration tests.
- `normalize.py` maps CLI values to canonical names.

### `inventory`

`rules.py` defines roughly fifty regex rules across RSA, DSA, Diffie-Hellman,
ECDH/ECDSA, EdDSA, AES, hashes, TLS, SSH, PGP, dependencies, and PQC/hybrid
families. `scanner.py` walks files with `util.paths.iter_scan_files`, skips
binary/oversized/excluded files, classifies context (source, config, CI,
container, dependency manifest, infrastructure), deduplicates findings, and
redacts evidence.

Findings are heuristic. The scanner does not build a data-flow graph, resolve
dynamic dispatch, or prove reachability.

### `lab`

- `vectors.py` defines `KatCase`/`KatVectorFile`, validates hex fields, and
  records provenance.
- `acvp.py` imports official ACVP prompt/expected pairs, normalizes operations,
  skips unsupported pre-hash/internal-interface groups, and records SHA-256
  hashes of the source files.
- `runner.py` executes keygen, verify, and decapsulate KATs plus functional
  tests. Deterministic encapsulation and signing are skipped where the
  provider interface does not expose explicit randomness.

### `providers`

`base.py` defines the provider interface: `probe`, `capabilities`, `keygen`,
`encapsulate`, `decapsulate`, `sign`, `verify`, `keygen_from_seed`,
`validate_public_key`, `supports_context`, and metadata. Providers canonicalize
algorithm and parameter-set names and raise typed errors.

`registry.py` constructs enabled providers, probes them within a timeout, and
optionally loads entry points in the `pqc_forge.providers` group. A provider
that fails to load becomes a `FailedProvider` with a clear error.

### `interop`

Builds producer/consumer cells for each algorithm/parameter/operation. Cells
record status, detail, and timing. With one provider the cells are self-interop;
the report says so explicitly.

### `adversarial`

`harness.py` contains:

- a deterministic negative suite (empty, all-zero, truncated, oversized,
  bit-flipped, and random inputs);
- a seeded mutational fuzzer using a deterministic PRNG;
- optional Atheris integration;
- corpus and artifact management.

All targets are in-process provider calls. There is no network attack surface.

### `benchmark`

`stats.py` computes count, min/max, mean, median, standard deviation, p90/p95/p99,
and optional IQR outlier exclusion. `runner.py` warms up, measures each
operation, records key material sizes (never key bytes), and captures environment
metadata. A time budget prevents unbounded runs.

### `tls`

`certs.py` parses DER/PEM certificates with `cryptography` and extracts subject,
issuer, SANs, validity, public-key algorithm/size, signature algorithm, and
SHA-256 fingerprint. `inspector.py` validates targets, enforces authorization,
opens a socket with timeout, negotiates TLS, and classifies the negotiated
group and hybrid/PQC status.

### `migration`

`policies.py` loads strict TOML/YAML policies. `assessor.py` converts inventory
evidence into rubric-based findings, calculates a qualitative readiness level,
and produces a methodology list. Severity is qualitative; no invented numeric
risk score is used.

### `reporting`

`schemas.py` maps report types to versioned JSON Schemas. `renderers.py`
provides JSON, HTML (Jinja2 autoescaping, no scripts), SARIF 2.1.0, CSV, and
terminal output. `write_report` refuses symlink targets and writes atomically
via a temporary file.

### `storage`

`db.py` stores report payloads as versioned JSON in SQLite with indexes for
type and time. Saves refuse payloads containing private-key markers.

## Data flow

```text
target ──> scanner ──> ScanReport ──> reporting ──> JSON/HTML/SARIF/CSV
                               └────> migration assessor ──> MigrationReport
provider ──> lab/interop/fuzz/benchmark ──> typed reports ──> reporting
                                                              └────> SQLite
```

## Report versioning

Every report has `schema_version` (currently `1.0`) and `report_type`. JSON
Schemas are generated from the Pydantic models by `pqc-forge report schema`.
Breaking changes require a schema version bump and a changelog entry.

## Extension points

- **Provider:** subclass `Provider`, implement the interface, and register it
  in `providers/registry.py` or via the `pqc_forge.providers` entry point.
- **Inventory rule:** add a `Rule` in `inventory/rules.py` with a unique ID,
  pattern, algorithm metadata, risk, and confidence.
- **Report renderer:** add a function in `reporting/renderers.py` and wire it
  into `format_report` and `supported_formats`.
- **Policy:** extend `MigrationPolicy` with validation and a matching
  assessment in `migration/assessor.py`.
