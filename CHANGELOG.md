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
- Neutralize CSV formula injection: cells that begin with `=`, `+`, `-`, `@`,
  tab, or carriage return are prefixed with a single quote.
- Strip C0/C1 control characters from redacted evidence and escape Rich markup
  in untrusted terminal values, preventing terminal-escape injection from
  scanned repositories and TLS certificate fields.
- Refuse dangling symlink report targets, not only existing symlinks, in
  `write_report()` and `ensure_safe_output_file()`.

### Changed

- Known-answer vector operations now run in a persistent worker process by
  default (`lab.process_isolation = true`) when the provider can be
  reconstructed by name. A timeout or crash kills the worker process tree and
  the next case starts a fresh worker; otherwise the report records the
  thread-timeout fallback.
- Timeout semantics are explicit in reports: KAT, functional, and
  interoperability reports distinguish enforceable process timeouts from
  worker-thread timeouts that cannot terminate a stuck native call.
- `scan.follow_symlinks = true` now actually traverses in-root directory
  symlinks. Resolved directories are cycle-checked, and symlinks that escape
  the scan root remain refused.
- TLS inspection now reports the group actually negotiated by an OpenSSL
  `s_client` handshake. Supported groups come from isolated single-group
  probes and are no longer treated as the negotiated result. When no group can
  be observed, `hybrid_negotiated`, `pqc_negotiated`, and
  `classical_fallback` are `null` instead of being guessed.
- Adversarial malformed-input operations run in a persistent worker process by
  default (`adversarial.process_isolation = true`). A timeout or crash kills
  the worker process tree and the next operation starts a fresh worker.
  Providers that cannot be reconstructed by name fall back to the thread helper
  and record that limitation.
- Interoperability reports classify each cell as `independent`,
  `shared-backend`, `self`, or `unknown`. `cryptography` and the OpenSSL CLI
  provider are reported as `shared-backend` because they share OpenSSL
  libcrypto and `cryptography` key-conversion paths. Summary counts and the
  report-level `independence` claim are derived from these cells.

### Fixed

- TLS group detection no longer calls `SSLContext.set_ecdh_curve()` with hybrid
  or ML-KEM group names, which are not curve names.
- `openssl list -tls-groups` output is parsed as either colon-separated or
  line-separated, and NIST curve aliases are normalized. Previously the
  single-line output caused every group to be skipped as "not offered".
- Repository metadata now points at `shubhamcodesdev/PQC-Forge` instead of the
  non-existent `pqc-forge/pqc-forge` organization in `pyproject.toml`,
  `mkdocs.yml`, `docs/installation.md`, and the SARIF renderer.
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

### Documentation

- Add `docs/review/FINAL_RELEASE_AUDIT.md` with reproduced evidence for TLS
  negotiation, OpenSSL parsing, process isolation, provider independence, key
  serialization, adversarial security, and release engineering.
- Update limitations, installation, providers, and CLI documentation to state
  where process timeouts are enforceable and where thread timeouts remain.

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
