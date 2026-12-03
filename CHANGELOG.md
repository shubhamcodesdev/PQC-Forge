# Changelog

All notable changes to PQC-Forge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it reaches 1.0.

## [Unreleased]

### Security

- Require `cryptography>=50.0` to address PYSEC-2026-3552 / CVE-2026-69247
  (PKCS#7 EnvelopedData Bleichenbacher oracle). The reference environment was
  re-verified with `cryptography` 51.0.0 / OpenSSL 4.1.1.
- Pin the development formatter to `ruff==0.17.6` so CI formatting is
  reproducible.

### Fixed

- OpenSSL CLI provider now returns raw public keys and seeds whenever the
  backend can reconstruct the private key, instead of leaking DER/PEM
  containers into functional size checks and interoperability cells. DER
  parsing and SubjectPublicKeyInfo reconstruction also work for ML-KEM-512,
  which the reference `cryptography` build does not expose; that parameter set
  keeps a PEM private key so self round-trips still work.
- OpenSSL CLI decapsulation rejects ciphertexts whose length does not match
  the parameter set with a clean `ValueError` instead of a provider error.
- OpenSSL CLI signing and verification report empty ML-DSA messages as
  unsupported rather than erroring, because `pkeyutl -rawin` cannot allocate a
  zero-length buffer.
- Interoperability and KAT integration tests now assert no failures or errors
  and tolerate honestly unsupported combinations instead of assuming every
  advertised provider implements every operation.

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
