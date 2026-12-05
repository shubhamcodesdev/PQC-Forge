# Final release audit — v0.1.0 release candidate

**Date:** 2026-12-05
**Repository:** `https://github.com/shubhamcodesdev/PQC-Forge`
**Audited tree:** uncommitted release-candidate changes on top of `bd247d4`
**Verdict:** **READY FOR RELEASE CANDIDATE REVIEW**

This audit reproduces the project's claims instead of trusting its tests. Every
result below was executed in the environments named in section 2. Where a claim
could not be verified, it is listed as a residual risk rather than asserted.

---

## 1. Scope, authorization, and method

The audit covered:

- TLS group detection and the distinction between *supported* and *negotiated*
  groups.
- OpenSSL subprocess construction, argument handling, parsing, and failure
  behavior.
- `ProcessWorker` lifecycle, timeout enforcement, crash recovery, and
  descendant cleanup.
- Provider independence claims for `cryptography`, the OpenSSL CLI, and
  `liboqs`.
- Private-key serialization and the seed-vs-expanded-key boundary.
- Adversarial security review: path traversal, symlinks, subprocess injection,
  temporary permissions, secret leakage, malformed ACVP/config input,
  misclassification, resource exhaustion, worker leaks, CSV/terminal injection,
  report generation, benchmark handling, and dependency risk.
- Release engineering: Python 3.11+, Windows/Linux, wheel and sdist, clean-venv
  install, CLI smoke, Docker, GitHub Actions, docs build, metadata, and URLs.
- Documentation accuracy: correctness, functional, vector, interop,
  independence, TLS capability vs negotiation, heuristic inventory, migration,
  and limitations.

Method: read the implementation, reproduced the risky paths with live servers
and malformed files, ran the full quality gate in three environments, built and
installed both artifacts in clean virtual environments, built and exercised the
Docker image, and ran a dependency audit. Test outcomes are reported exactly as
observed; tests that were not run are not presented as passed.

### Findings summary

| Severity | Finding | Status |
| --- | --- | --- |
| High | Broken/dangling symlink could bypass the report-writer symlink guard | Fixed |
| Medium | Untrusted KAT vector operations used only a non-enforceable thread timeout | Fixed (process isolation) |
| Medium | CSV formula injection from untrusted repository evidence | Fixed |
| Medium | Control characters could reach terminal output (escape injection) | Fixed |
| Low | `scan.follow_symlinks=true` did not traverse directory symlinks and had no cycle bound | Fixed |
| Low | Timeout semantics were not stated per report | Fixed (explicit limitations) |

No finding was rejected as "not a bug." Each was reproduced, corrected, and
covered by a regression test.

---

## 2. Exact environments and commands

### Environments

| Environment | Python | `cryptography` | OpenSSL | Result |
| --- | --- | --- | --- | --- |
| Windows reference host | 3.13.0 | 51.0.0 | 4.1.1 (Python backend); no PQC CLI | 203 passed, 5 skipped |
| Linux `python:3.12-slim` | 3.12 | 51.0.1 | 3.5.10 (system CLI) | 208 passed |
| Linux `python:3.11-slim` | 3.11 | 51.0.1 | 3.5.10 (system CLI) | 208 passed |
| Docker `pqc-forge:audit` | 3.13.18 | 51.0.1 | 3.5.9 (system CLI) | build + CLI smoke passed |

The five Windows skips are all symlink tests that require Developer Mode or
elevation; the same paths pass on Linux.

### Commands

```bash
# Windows (PYTHONPATH=src)
python -m pytest -q
python -m ruff check src tests tools benchmarks
python -m ruff format --check src tests tools benchmarks
python -m mypy src/pqc_forge

# Linux containers
python -m pytest -q

# Packaging and installation
python -m build
python -m venv <clean>
<clean>/bin/pip install dist/pqc_forge-0.1.0-py3-none-any.whl   # and the sdist
pqc-forge --version
pqc-forge scan examples/sample-project --format json --no-save
pqc-forge lab kat -a ml-kem -p ML-KEM-768 --provider cryptography --format json --no-save
pqc-forge interop run -a ml-kem -p ML-KEM-768 --format json --no-save

# Documentation
python -m mkdocs build --strict

# Docker
docker build -t pqc-forge:audit .
docker run --rm pqc-forge:audit --version

# Dependency audit
python -m pip_audit
```

### Observed gate results

```text
Windows:  203 passed, 5 skipped
Linux 3.12: 208 passed
Linux 3.11: 208 passed
ruff check: All checks passed!
ruff format --check: 79 files already formatted
mypy: Success: no issues found in 51 source files
mkdocs build --strict: Documentation built successfully
pip-audit: No known vulnerabilities found
```

The only warning is a `PytestCollectionWarning` for the `TestStatus` enum
because it begins with `Test`. It is cosmetic and does not affect collection of
the real test classes.

---

## 3. TLS group detection

### Claim under test

The inspector must report the group actually negotiated by a handshake, and
must never infer the negotiated group from isolated support probes.

### Implementation reviewed

`src/pqc_forge/tls/inspector.py` performs two distinct observations:

- **negotiated**: one default `openssl s_client` handshake, parsed for a TLS 1.3
  `Negotiated TLS1.3 group` line or a TLS 1.2 `Peer Temp Key` /
  `Server Temp Key` line.
- **supported**: one isolated `openssl s_client -groups <group>` handshake per
  candidate. A candidate is "supported" only if that handshake completes and
  actually negotiates the requested group.

`hybrid_negotiated`, `pqc_negotiated`, and `classical_fallback` are derived only
from the negotiated group. When no group is observable they are `null`, not
guessed.

### Live reproduction (Docker, OpenSSL 3.5.9)

Hybrid server started with `-groups X25519MLKEM768:X25519`:

```text
connected: true
negotiated_group: X25519MLKEM768
negotiated_group_source: openssl s_client
key_exchange_group: X25519MLKEM768
hybrid_negotiated: true
pqc_negotiated: true
classical_fallback: false
supported_groups: ["X25519MLKEM768", "X25519"]
group_probes:
  MLKEM768: isolated handshake did not complete
  X25519: isolated handshake negotiated X25519
  X25519MLKEM768: isolated handshake negotiated X25519MLKEM768
```

Classical-only server with `-groups X25519`:

```text
connected: true
negotiated_group: X25519
key_exchange_group: X25519
hybrid_negotiated: false
pqc_negotiated: false
classical_fallback: true
```

Closed port (`127.0.0.1:9`):

```text
connected: false
key_exchange_group: null
hybrid_negotiated: null
pqc_negotiated: null
classical_fallback: null
method: unavailable
exit code: 6 (NETWORK_ERROR)
```

Malformed targets (`""`, full URLs, paths, spaces, leading `-`, overlong
strings) are rejected by `validate_target()` with `ValidationError` before any
subprocess runs. External targets require both configuration and `--authorized`.

### Conclusion

TLS negotiation classification is evidence-driven. A supported group never
changes the negotiated classification, and a failed handshake produces `null`
capabilities instead of a false positive. **Passed.**

---

## 4. OpenSSL subprocess and parsing

- All OpenSSL invocations use list-form arguments with `shell=False`. Targets are
  validated against a hostname/IP grammar, so no shell metacharacters reach the
  command line.
- The provider's `_run` uses `subprocess.run(..., timeout=...)` and raises a
  provider error on timeout. The TLS inspector additionally bounds each
  `s_client` probe with its own timeout.
- `openssl list -tls-groups` emits one colon-separated line on 3.5.x; the parser
  splits on both colons and whitespace, so neither format is misread.
- TLS 1.2 curve aliases (`secp256r1`) are normalized to the report's
  `prime256v1` spelling.
- `<NULL>`, `(NONE)`, and unrecognized group lines map to `None` rather than a
  guessed group.
- Probe failures are captured per candidate and reported as "did not complete"
  instead of aborting the whole inspection.

### Conclusion

Subprocess construction and parsing are safe for the documented inputs, and
parser failures degrade to honest `null`/error values. **Passed.**

---

## 5. ProcessWorker lifecycle and timeout semantics

### Implementation reviewed

`src/pqc_forge/util/process.py` provides a persistent, `spawn`-based worker that
rebuilds the provider from a name and a small picklable options mapping. It
supports `ping`, `keygen`, `keygen_from_seed`, `encapsulate`, `decapsulate`,
`sign`, `verify`, `validate_public_key`, and `capabilities`.

- Each `call()` has an explicit deadline.
- On timeout or unexpected exit the worker is discarded and the next call
  starts a fresh worker.
- `psutil` walks the process tree and terminates descendants, including native
  child processes, before killing the worker itself.
- Unknown providers are refused by `supports_process_isolation()`.

### Where isolation is enforced

| Path | Mechanism | Enforceable termination |
| --- | --- | --- |
| Adversarial malformed inputs | `ProcessWorker` (default) | Yes |
| KAT untrusted vector operations | `ProcessWorker` (default) | Yes |
| Functional tests | worker-thread timeout | No |
| Interoperability cells | worker-thread timeout | No |
| Job manager | worker-thread / cooperative | No |

The KAT path was added during this audit: `LabConfig.process_isolation`
defaults to `true`, `_KatBackend` routes `keygen_from_seed`, `verify`, and
`decapsulate` through the worker, and `run_kat` records which mechanism was
used. If isolation is disabled or the provider cannot be reconstructed, the
report states that the fallback thread timeout cannot forcibly terminate a
stuck native call.

### Reproduction

- `tests/unit/test_process_worker.py` verifies timeout kill + restart, crash
  detection + restart, descendant cleanup, and unknown-provider refusal.
- `tests/unit/test_lab.py` verifies that KAT reports the enforceable process
  timeout when the worker is active, and the thread fallback when isolation is
  disabled.
- Docker `lab kat` output includes: "Untrusted vector operations run in a
  separate worker process; a timeout or crash kills the worker process tree and
  the next case starts a fresh worker."

### Residual risk

The worker is a fault-containment mechanism, not a security sandbox. It does not
restrict filesystem, network, or memory access. Functional, interop, and job
paths remain thread-based and say so in their reports.

### Conclusion

The most adversarial input class (malformed operations) and untrusted vector
operations now have enforceable process timeouts. Remaining thread-based paths
are labelled honestly. **Passed with documented residual risk.**

---

## 6. Provider independence

### Claim under test

`cryptography` and the OpenSSL CLI share OpenSSL libcrypto, and the OpenSSL
provider uses `cryptography` to expand FIPS 203/204 raw seeds. Their agreement
must not be labelled independent.

### Implementation reviewed

`src/pqc_forge/models.py` defines `ProviderIndependence`
(`independent`, `shared-backend`, `self`, `unknown`). `src/pqc_forge/interop/matrix.py`
classifies each pair:

- same provider → `self`;
- `cryptography` ↔ `openssl` → `shared-backend`;
- `liboqs` ↔ OpenSSL-backed → `independent` with a shared-utility caveat;
- anything else → `unknown`.

The report-level claim is `independent` only when at least one passing cell is
independent.

### Live reproduction (Linux, OpenSSL 3.5.10)

```text
providers: ["cryptography", "openssl"]
total=21 passed=20 unsupported=1 failed=0 errors=0
independent_passed=0 shared_backend_passed=10 self_passed=10
independence.claim: shared-backend
```

Docker reproduces the same classification. The Windows clean-venv run has only
`cryptography`, so it reports `claim=self` with a self-interop statement.

### Conclusion

No independence is claimed where implementations share a backend. **Passed.**

---

## 7. Key serialization

### Claim under test

Seed-only PKCS#8 reconstruction must not be presented as a portable
independent path.

### Finding

OpenSSL 3.5.x rejects seed-only PKCS#8 containers for all supported parameter
sets (`pkey rc=1`, "Could not find private key"). OpenSSL's usable PKCS#8 output
contains the expanded private key after the seed. Reconstructing a usable
container from the seed alone would require reimplementing FIPS 203/204 key
expansion, which this project deliberately does not do.

### Resolution

The OpenSSL provider retains the `cryptography` conversion path for raw seeds.
Interoperability cells for that pair are labelled `shared-backend`. ML-KEM
decapsulation KAT cases that require a full `dk` are reported `unsupported`
because the backend imports seed-form keys.

### Conclusion

The limitation is real, documented, and classified rather than hidden.
**Passed with documented limitation.**

---

## 8. Adversarial security review

| Area | Test / inspection | Result |
| --- | --- | --- |
| Path traversal | CLI `--output` is user-controlled and writes where the user asks (like `cp`); no untrusted value is used to build a report path | Acceptable; documented |
| Symlinked report target | Existing **and dangling** symlinks are refused by `write_report()` and `ensure_safe_output_file()` | Fixed |
| Symlink traversal | Default off; when enabled, resolved and cycle-checked, and escapes are refused | Fixed |
| Subprocess injection | List-form args, `shell=False`, validated TLS target | Safe |
| Temp permissions | Temp directories created with `0o700` | Safe |
| Secret leakage | Evidence redaction for private-key blocks and common secret assignments; store refuses private-key markers | Safe |
| Control characters | C0/C1 stripped from redacted evidence; Rich markup escaped in untrusted terminal values | Fixed |
| CSV injection | Cells beginning with `=`, `+`, `-`, `@`, tab, or CR are prefixed with `'` | Fixed |
| Malformed ACVP | `vectors import` with invalid JSON exits 3 with a clean message, no traceback | Safe |
| Malformed TOML | `--config` with invalid TOML exits 2 with a clean message | Safe |
| Malformed YAML | Migration policy with invalid YAML exits 2 with a parser message | Safe |
| HTML reporting | Jinja autoescape enabled; templates contain no scripts | Safe |
| SQL | Parameterized queries in `storage/db.py` | Safe |
| Worker leaks | Timeout/crash discards the worker; `close()` kills the descendant tree | Safe |
| Resource limits | File, size, and finding limits enforced and reported | Safe |
| Dependency risk | `pip-audit` reports no known vulnerabilities | Safe |
| Secrets in tree | `git grep` finds only detection/redaction patterns, no real secrets | Safe |

Malformed-input reproductions:

```text
vectors import <bad.json>     -> exit 3, "cannot read ACVP file ... Expecting property name"
--config <bad.toml> scan      -> exit 2, "cannot read configuration ... Expected '=' after a key"
migrate assess --policy <bad.yaml> -> exit 2, YAML parser message, no traceback
```

### Residual risks

- User-supplied `--output` paths are not confined to the project directory. This
  matches normal CLI behavior and is not a traversal vulnerability, but users
  should treat output paths as privileged input.
- Report files can contain hostile repository text; CSV/terminal renderers
  neutralize formula and escape injection, but reviewers should still open
  reports in a controlled viewer.
- `scan.follow_symlinks` is bounded by resolved-directory cycle checks, but hard
  links and mount points are not detected.

**Passed with documented residuals.**

---

## 9. Release engineering

### Packaging

```text
pqc_forge-0.1.0-py3-none-any.whl   721,401 bytes
pqc_forge-0.1.0.tar.gz             745,719 bytes
```

- Wheel contains 63 files, including the HTML template and six bundled vector
  files; it does **not** contain the test suite.
- sdist contains 115 files, including `docs/`, `tests/`, and `examples/`.
- `requires-python = ">=3.11"`; classifiers list 3.11, 3.12, and 3.13.
- Runtime dependencies are bounded (`cryptography>=50.0,<52.0`, `psutil>=5.9,<8.0`,
  etc.).
- Project URLs point to `shubhamcodesdev/PQC-Forge`.

### Clean-environment install

- Wheel installed into a fresh venv: `pqc-forge 0.1.0`, `scan` exit 0,
  `lab kat` exit 0 (3 passed, 3 unsupported, process-isolation limitation
  present), `interop run` exit 0 (`self` claim, 0 failed).
- sdist installed into a separate fresh venv: `pqc-forge 0.1.0`, `lab kat`
  exit 0 (3 passed, 3 unsupported).

### Docker

- `docker build -t pqc-forge:audit .` succeeded.
- Image runs as non-root `forge` (uid 10001), uses OpenSSL 3.5.9 and
  `cryptography` 51.0.1.
- `--version`, `scan`, and `lab kat` exit 0 inside the image.
- TLS hybrid, classical, and failed-connection cases behave as in section 3.

### CI

- `.github/workflows/ci.yml` runs lint, format check, mypy, pytest, and CLI smoke
  on Ubuntu and Windows across Python 3.11, 3.12, and 3.13.
- `.github/workflows/release.yml` repeats the quality gate, builds the wheel and
  sdist, installs the wheel in a clean venv, and publishes artifacts on tags.
- `.github/workflows/security.yml` runs CodeQL and `pip-audit`.

### Documentation

- `mkdocs build --strict` succeeds with the audit and remediation pages in the
  navigation.
- The docs distinguish heuristic inventory from correctness, self-interop from
  independent validation, supported TLS groups from negotiated groups, and
  process timeouts from thread timeouts.

**Passed.**

---

## 10. Documentation accuracy and final verdict

### Claims checked against evidence

| Claim | Evidence | Accurate |
| --- | --- | --- |
| KAT vectors come from official ACVP with SHA-256 provenance | Bundled files carry source/URL/revision/hash; importer validates | Yes |
| TLS reports the negotiated group, not a supported probe | Live hybrid/classical/failed reproductions in section 3 | Yes |
| Adversarial malformed inputs are process-isolated | Worker tests + Docker report limitation text | Yes |
| KAT vector operations are process-isolated | Worker path + Docker report limitation text | Yes |
| `cryptography`/OpenSSL interop is `shared-backend` | Linux and Docker reports: 0 independent, 10 shared, 10 self | Yes |
| Functional/interop/job timeouts are thread-based | Explicit report limitations | Yes |
| CSV and terminal output neutralize injection | Regression tests + renderer code | Yes |
| Symlink and dangling-symlink targets are refused | Regression tests + code | Yes |
| No cryptographic primitive is implemented locally | Code review: providers call libraries/CLI | Yes |
| Unsupported cases are not counted as passes | KAT reports 3 passed / 3 unsupported; skipped != passed | Yes |

### Residual risks and open items

1. No independent provider is present in the reference environments. Interop is
   `shared-backend`, and the report says so.
2. The worker is fault containment, not a sandbox; it does not restrict
   filesystem, network, or memory access.
3. Functional, interop, and job paths still use a non-enforceable thread
   timeout; their reports state this.
4. TLS inspection does not build a trust chain or check revocation.
5. Packaging has no committed lockfile; production users should pin.
6. Docker is smoke-tested manually, not in CI (documented).
7. No external cryptographic or security review has been performed.

### Verdict

**READY FOR RELEASE CANDIDATE REVIEW.**

The four original remediation findings are fixed and reproduced. The additional
hardening found during this audit (dangling-symlink bypass, CSV formula
injection, control-character injection, KAT timeout isolation, symlink-cycle
handling) is fixed with regression tests. The full gate passes on Windows
Python 3.13, Linux Python 3.11, and Linux Python 3.12; wheel and sdist install
cleanly; Docker and docs build; dependency audit is clean. The project does not
overstate correctness, independence, TLS negotiation, or timeout guarantees.

This verdict is for **release-candidate review**, not for a claim of production
security certification. The residual risks above must remain visible in the
release notes and documentation.
