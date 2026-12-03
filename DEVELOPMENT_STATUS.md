# Development status

**Version:** 0.1.0 (beta)
**Last verified:** 2026-12-03
**Reference environment:** Windows, CPython 3.13.0, `cryptography` 51.0.0
(OpenSSL 4.1.1 backend), Typer 0.27.0, Pydantic 2.9.2, pytest 8.x, Hypothesis
6.x. Linux CI parity was re-verified in a `python:3.12-slim` container with
`cryptography` 51.0.0 and the system OpenSSL CLI 3.5.9.

This file records what is implemented, what was actually executed in the
reference environment, and what remains limited. It is deliberately more
conservative than the feature list.

## Summary

| Milestone | Status | Verification |
| --- | --- | --- |
| 1. Repository, packaging, configuration | Complete | Editable install, `pqc-forge --version`, strict TOML tests |
| 2. Provider abstraction + `cryptography` | Complete | Probe + round trips for ML-KEM-768/1024, ML-DSA-44/65/87 |
| 3. Optional OpenSSL / liboqs providers | Implemented; OpenSSL verified | Round-trip probe and raw-key interop against OpenSSL CLI 3.5.9 in Linux |
| 4. Inventory scanner | Complete | Rules, suppression, redaction, limits, custom rules |
| 5. PQC test lab + ACVP vectors | Complete for available sets | 6 bundled vector files with pinned provenance |
| 6. Interoperability matrix | Complete | Self-interop 5/5; cross-provider 20/21 in Linux (one ML-KEM-512 cell unsupported) |
| 7. Adversarial + fuzzing | Complete (builtin) | Deterministic suite and seeded fuzz, no findings |
| 8. Benchmarking | Complete | Statistics, outliers, environment metadata |
| 9. TLS / hybrid analyzer | Complete (authorization-gated) | Certificate parsing + local/authorized probing |
| 10. Migration assessment | Complete | Policy-driven, qualitative rubric |
| 11. Reporting + storage | Complete | JSON/HTML/SARIF/CSV/terminal, schemas, SQLite |
| 12. CLI | Complete | All subcommands help-checked and exercised |
| 13. Tests | 187 passed on Linux; 185 passed, 2 skipped on Windows | Unit, integration, security, property, fixtures |
| 14. Docs, examples, CI, Docker | Complete | README, docs set, examples, workflows, Dockerfile |

Test count reflects the suite at the time of writing; re-run `python -m pytest`
for the current number.

## Verified in this environment

- `cryptography` provider probes and round-trips:
  - ML-KEM-768, ML-KEM-1024 (keygen, encapsulate, decapsulate)
  - ML-DSA-44, ML-DSA-65, ML-DSA-87 (keygen, sign, verify, context)
- ACVP known-answer tests:
  - ML-KEM key generation: passes for supported sets.
  - ML-DSA key generation and pure signature verification: passes for
    supported groups.
  - ML-KEM decapsulation cases that require a full `dk` are reported
    `unsupported` (the backend imports seed-form keys).
  - SLH-DSA cases are reported `unsupported` in this backend.
- Inventory scanning of this repository and `examples/sample-project`.
- Interoperability self-matrix (5/5 cells), with an explicit
  "self-interop, not independent" limitation.
- Linux container validation with OpenSSL CLI 3.5.9:
  - the provider probe round-trips ML-KEM-512/768/1024 and ML-DSA-44/65/87;
  - the cross-provider matrix reports 20 passed, 1 unsupported (ML-KEM-512
    cross-provider), 0 failed, 0 errors;
  - functional ML-KEM and ML-DSA runs report 0 failed and 0 errors, with
    OpenSSL-specific empty-message and context cases reported unsupported.
- Deterministic adversarial suites for ML-KEM and ML-DSA with no findings.
- Seeded fuzzing with reproducible artifact hashes.
- Benchmarks for ML-KEM and ML-DSA with IQR outlier handling.
- CLI help for every command, plus `doctor --json`, `scan`, `lab`,
  `interop`, `fuzz`, `benchmark`, `migrate`, `tls`, `report`, `results`,
  `providers`, and `vectors`.
- `ruff check`, `ruff format --check`, and strict `mypy` on the package.

## Not verified / unavailable

| Item | Reason | Behavior |
| --- | --- | --- |
| ML-KEM-512 | Not exposed by the reference `cryptography` build | Reported unsupported |
| SLH-DSA | Not exposed by the reference `cryptography` build | Reported unsupported |
| OpenSSL CLI provider on Windows | No PQC-capable `openssl` binary on the reference host | Provider unavailable with error detail; verified separately in Linux |
| liboqs provider | `oqs` not installed | Provider unavailable with error detail |
| Atheris engine | Not installed; Linux-only | Command returns exit code 4 with guidance |
| Full ACVP `dk` decapsulation | Backend uses seed-form private keys | Cases skipped as unsupported |
| Symlink safety tests | Windows without Developer Mode/elevation | Tests skip; code path present |
| macOS | Not exercised in the reference environment | Code paths are platform-neutral |
| Docker image | Built and smoke-tested manually; not part of CI | `docker build` and `lab kat` in the image succeeded |

## Known gaps and follow-ups

- **Provider breadth.** Additional validated providers (system OpenSSL, a
  FIPS-validated module) would turn self-interop into independent interop.
- **Vector breadth.** The bundled ACVP subsets are small and deterministic.
  Expanding them is safe but increases repository size; the importer supports
  it.
- **Coverage-guided fuzzing.** The builtin engine is mutational. Atheris is
  wired but untested here.
- **TLS trust validation.** The inspector parses the leaf certificate and the
  negotiated parameters; it does not build a trust chain or check revocation.
- **Scanner depth.** Detection is line-oriented regex with context
  classification; no data-flow or reachability analysis.
- **Dependency readiness.** Inventory recognizes dependency manifests, but does
  not query package registries for PQC support (by design, to stay offline).
- **Report schema versioning.** Schemas are versioned at `1.0`; a formal
  compatibility policy will be needed before 1.0.
- **Packaging.** A lockfile is not committed; production users should pin.

## Quality gate

```bash
python -m pytest
python -m ruff check src tests tools benchmarks
python -m ruff format --check src tests tools benchmarks
python -m mypy src/pqc_forge
```

The suite is run on Windows and Linux in CI. Windows skips the two symlink
tests when Developer Mode or elevation is unavailable; Linux runs them.

## Roadmap toward 1.0

1. Add at least one independent provider to CI so interop is meaningful.
2. Expand ACVP coverage and add automated provenance re-verification.
3. Add coverage-guided fuzzing on Linux CI.
4. Add TLS chain validation and optional trust-store checks.
5. Add a compatibility policy and schema migration tooling.
6. Run the Docker image and multi-OS CI on every release.
7. Obtain external cryptographic review of methodology and claims.

## Honesty statement

No cryptographic primitive is implemented in this repository. No result in
this repository was fabricated. Unsupported operations are reported as
unsupported, skipped cases are not counted as passes, and every report carries
limitations. Where a claim could not be verified in the reference environment,
this file says so.
