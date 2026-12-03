# Changelog

All notable changes to PQC-Forge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it reaches 1.0.

## [Unreleased]

### Planned

- Additional independent providers in CI so interoperability is meaningful.
- Expanded ACVP coverage and automated provenance re-verification.
- Coverage-guided fuzzing on Linux CI.

## [0.1.0] - 2026-12-03

### Added

- Modular monolith with inventory, PQC test lab, provider abstraction,
  interoperability, adversarial testing, benchmarking, TLS inspection,
  migration assessment, reporting, and local storage.
- Typer CLI with stable exit codes, JSON output, CI gates, and schema export.
- Provider-backed ML-KEM and ML-DSA testing through `cryptography`.
- Optional OpenSSL CLI and liboqs-python providers with dynamic capability
  probing and graceful unavailability.
- Curated NIST ACVP vectors with pinned revision and SHA-256 provenance for
  ML-KEM, ML-DSA, and SLH-DSA.
- ACVP prompt/expected importer with skip reporting.
- Heuristic inventory scanner with roughly fifty rules, context
  classification, confidence, evidence redaction, suppression, and limits.
- Deterministic adversarial suite and seeded mutational fuzzer; optional
  Atheris engine.
- Benchmark statistics with IQR outlier handling and environment metadata.
- Authorized TLS inspection with certificate parsing and hybrid/PQC
  classification.
- Policy-driven migration assessment with qualitative readiness, severity, and
  priority rubric.
- Versioned JSON/HTML/SARIF/CSV/terminal renderers and JSON Schema export.
- SQLite result store that refuses private-key markers.
- Unit, integration, security, and Hypothesis property tests.
- Documentation, threat model, limitations, examples, Docker image, and CI.

### Security

- External TLS inspection disabled by default; requires configuration and
  `--authorized`.
- Symlinks not followed by default; file/finding/iteration/timeout limits.
- Private-key and credential redaction in evidence and reports.
- No telemetry, uploads, or remote execution.

### Known limitations

- ML-KEM-512 and SLH-DSA are unavailable in the reference `cryptography`
  build; they are reported unsupported rather than simulated.
- Full ACVP decapsulation keys (`dk`) are not importable by the seed-based
  backend; affected KAT cases are skipped.
- The built-in fuzzer is deterministic and mutational, not coverage-guided.
- Inventory scanning is heuristic and not data-flow aware.
- TLS inspection does not validate trust chains or perform revocation checks.
