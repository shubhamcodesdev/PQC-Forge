# Development status

**Version:** 0.1.0 (beta)
**Last verified:** 2026-12-05
**Reference environment:** Windows, CPython 3.13.0, `cryptography` 51.0.0
(OpenSSL 4.1.1 backend), Typer 0.27.0, Pydantic 2.9.2, pytest 9.1.1, Hypothesis
6.x. Linux parity was re-verified in `python:3.12-slim` (208 passed) and
`python:3.11-slim` (208 passed) containers with `cryptography` 51.0.1 and the
system OpenSSL CLI 3.5.10. The Docker image was built and smoke-tested with
`cryptography` 51.0.1 and OpenSSL CLI 3.5.9.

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
| 5. PQC test lab + ACVP vectors | Complete for available sets | 6 bundled vector files with pinned provenance; KAT vector operations process-isolated by default |
| 6. Interoperability matrix | Complete | 20 passed, 1 unsupported in Linux: 10 self + 10 shared-backend, 0 independent; independence explicitly classified |
| 7. Adversarial + fuzzing | Complete (builtin) | Process-isolated malformed inputs; deterministic suite and seeded fuzz, no findings |
| 8. Benchmarking | Complete | Statistics, outliers, environment metadata |
| 9. TLS / hybrid analyzer | Complete (authorization-gated) | OpenSSL `s_client` negotiated-group detection; supported groups reported separately |
| 10. Migration assessment | Complete | Policy-driven, qualitative rubric |
| 11. Reporting + storage | Complete | JSON/HTML/SARIF/CSV/terminal, schemas, SQLite; CSV formula injection neutralized |
| 12. CLI | Complete | All subcommands help-checked and exercised |
| 13. Tests | 203 passed, 5 skipped on Windows; 208 passed on Linux (Python 3.11 and 3.12) | Unit, integration, security, property, fixtures |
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
- Interoperability self-matrix, with an explicit "self-interop, not
  independent" limitation and per-cell independence classification.
- Linux container validation with OpenSSL CLI 3.5.10:
  - the provider probe round-trips ML-KEM-512/768/1024 and ML-DSA-44/65/87;
  - the cross-provider matrix reports 20 passed, 1 unsupported (ML-KEM-512
    cross-provider), 0 failed, 0 errors;
  - the report classifies 10 passing cells as `shared-backend` and 10 as
    `self`; no cell is claimed as `independent` because both providers share
    OpenSSL libcrypto and `cryptography` key-conversion paths;
  - functional ML-KEM and ML-DSA runs report 0 failed and 0 errors, with
    OpenSSL-specific empty-message and context cases reported unsupported.
- TLS group detection against a local TLS 1.3 `s_server`: the default handshake
  negotiated `X25519MLKEM768`; isolated probes reported `X25519MLKEM768`,
  `X25519`, `X448`, and the NIST curves as supported; `MLKEM768` did not
  complete. Supported groups are not used to classify the negotiated result.
- Deterministic adversarial suites for ML-KEM and ML-DSA with no findings;
  malformed operations run in a separate worker process that is killed and
  restarted after a timeout or crash.
- Known-answer vector operations run in the same kind of persistent worker
  process when `lab.process_isolation` is enabled and the provider can be
  reconstructed by name. The report states whether the enforceable process
  timeout or the thread fallback was used.
- CSV rendering neutralizes formula-leading cells, and terminal rendering
  strips control characters from evidence and untrusted certificate fields.
- Symlink-following scans terminate on cycles and still refuse escapes.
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
  FIPS-validated module) would turn self-interop into independent interop. The
  current `cryptography`/OpenSSL CLI pair is explicitly `shared-backend`.
- **Raw-key conversion.** The OpenSSL CLI provider uses `cryptography` to expand
  raw FIPS 203/204 seeds because OpenSSL rejects seed-only PKCS#8 containers.
  This keeps the two providers on a shared implementation path.
- **Timeout scope.** Known-answer and adversarial operations are process-isolated
  by default. Functional tests, interoperability cells, and the job manager still
  use the thread-based helper; their reports state that a stuck native call
  cannot be forcibly terminated.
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
