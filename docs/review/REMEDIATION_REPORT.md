# Remediation report

**Date:** 2026-12-04
**Repository:** `https://github.com/shubhamcodesdev/PQC-Forge`
**Baseline commit:** `bd247d4`
**Working tree:** uncommitted remediation changes (not pushed)

This report records four review findings, how each was reproduced, what was
changed, what was tested, and what remains limited. It intentionally separates
"verified here" from "not verified" and does not claim provider independence
where the implementations share a backend.

## Environment

| Environment | Python | `cryptography` | OpenSSL | Result |
| --- | --- | --- | --- | --- |
| Windows reference host | 3.13.0 | 51.0.0 | 4.1.1 (Python backend); no PQC CLI | 199 passed, 2 skipped |
| Linux container | 3.12 | 51.0.1 | 3.5.10 (system CLI) | 201 passed |
| Docker image `pqc-forge:remediation` | 3.13.18 | 51.0.1 | 3.5.9 (system CLI) | build + CLI smoke passed |

The two Windows skips are the pre-existing symlink tests that require Developer
Mode or elevation. They pass in the Linux container.

## Summary

| Priority | Finding | Status |
| --- | --- | --- |
| 1 | TLS hybrid detection conflated isolated support with the negotiated group | Fixed |
| 2 | Timeouts could not stop a stuck provider call | Fixed for the adversarial harness |
| 3 | Interoperability reports did not classify provider independence | Fixed; shared-backend results are now labelled |
| 4 | Repository metadata pointed at the wrong GitHub organization | Fixed |

## 1. TLS hybrid detection

### Reproduced finding

The previous inspector attempted to restrict the Python TLS stack with
`SSLContext.set_ecdh_curve(group)` and then treated a successful isolated probe
as the negotiated result:

```python
context.set_ecdh_curve(group)          # hybrid names are not curve names
...
hybrid_negotiated = bool(hybrid_groups)
key_exchange_group = hybrid_groups[0] if hybrid_groups else ...
```

That design has two independent defects:

1. `set_ecdh_curve()` selects an elliptic curve, not a TLS key-exchange group.
   Hybrid and pure ML-KEM group names are not valid curve arguments.
2. A group that succeeds in an isolated probe is only *supported* by the local
   stack and server. It is not necessarily the group used by the default or
   application connection.

Reproduction with OpenSSL 3.5.10 against a local `s_server`:

```text
$ openssl list -tls-groups
secp256r1:...:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024

$ openssl s_client -connect 127.0.0.1:4443 -brief -no_ign_eof
CONNECTION ESTABLISHED
Negotiated TLS1.3 group: X25519MLKEM768

$ openssl s_client -connect 127.0.0.1:4443 -brief -no_ign_eof -groups X25519
CONNECTION ESTABLISHED
Peer Temp Key: X25519, 253 bits

$ openssl s_client -connect 127.0.0.1:4443 -brief -no_ign_eof -groups MLKEM768
... ssl/tls alert handshake failure ...
Negotiated TLS1.3 group: <NULL>
New, (NONE), Cipher is (NONE)
```

### Fix

`src/pqc_forge/tls/inspector.py` was rewritten around two distinct
observations:

- `negotiated`: the group reported by a default `openssl s_client` handshake.
- `supported`: groups that complete an isolated `s_client -groups <group>`
  handshake and actually negotiate that group.

`set_ecdh_curve()` was removed. The parser accepts TLS 1.3
`Negotiated TLS1.3 group` lines and TLS 1.2 `Peer Temp Key` /
`Server Temp Key` lines, normalizes curve aliases, and returns `None` for
`<NULL>` or unrecognized values. Classification fields
(`hybrid_negotiated`, `pqc_negotiated`, `classical_fallback`) are derived only
from the negotiated group. When the group is unobservable or unrecognized they
are `None` instead of being guessed from support probes.

`openssl list -tls-groups` emits a single colon-separated line on OpenSSL 3.5.
The parser now accepts both colon and newline separators and normalizes
`secp256r1` to the report's `prime256v1` spelling. Before that correction every
candidate was incorrectly marked "not offered by the local OpenSSL build".

### Tests

`tests/unit/test_tls.py` adds:

- hybrid, classical X25519, and NIST-curve parsing;
- `<NULL>` is not treated as a classical fallback;
- colon-separated local group list parsing;
- a support probe for a hybrid group does not change a classical negotiated
  result;
- unobservable groups leave classification fields `None`.

End-to-end validation against a local TLS 1.3 `s_server`:

```text
negotiated: X25519MLKEM768
supported: ('X25519MLKEM768', 'X25519', 'X448', 'prime256v1', 'secp384r1', 'secp521r1')
X25519MLKEM768: isolated handshake negotiated X25519MLKEM768
X25519: isolated handshake negotiated X25519
prime256v1: isolated handshake negotiated prime256v1
MLKEM768: isolated handshake did not complete
```

## 2. Enforceable process-based timeouts

### Reproduced finding

`src/pqc_forge/util/timing.py::run_with_timeout` uses a
`ThreadPoolExecutor`. On timeout it calls `future.cancel()` and
`executor.shutdown(wait=False)`. Python cannot forcibly stop a running thread,
so a native provider call that hangs continues to run after the timeout is
reported. The process is contaminated and later measurements or operations can
be affected.

The adversarial harness used this helper for every malformed input, which is
the least trusted input class in the project.

### Fix

Added `src/pqc_forge/util/process.py` with a persistent `ProcessWorker`:

- a `spawn`-based child process rebuilds the provider by name from a small,
  picklable options mapping;
- each call has an explicit deadline;
- a timeout or unexpected exit discards the worker;
- the next call starts a fresh worker;
- `psutil` walks and terminates the full descendant tree, including native
  child processes;
- crash detection raises `WorkerCrashed` (added to `errors.py`);
- `supports_process_isolation()` gates providers that can be reconstructed.

`src/pqc_forge/adversarial/harness.py` now routes malformed decapsulation,
verification, signing, encapsulation, and public-key validation through the
worker. Baseline key generation and baseline valid operations still run
in-process because their inputs are controlled. If isolation is disabled or a
provider cannot be rebuilt, the harness falls back to the thread helper and adds
an explicit limitation to the report. The report also counts worker crashes.

The new configuration key `adversarial.process_isolation` defaults to `true`.

### Tests

`tests/unit/test_process_worker.py` verifies:

- a call that exceeds its deadline is killed and the next call restarts the
  worker;
- an intentional worker crash is detected and the next call restarts;
- descendant processes spawned by the worker are terminated on close;
- unknown providers are rejected.

### Remaining limitation

Adversarial malformed inputs and untrusted known-answer vector operations use
process isolation. Functional tests, the interoperability matrix, and the job
runner still use the thread-based helper; their reports state that a stuck
native call cannot be forcibly terminated. The worker is a fault-containment
mechanism, not a security sandbox: it does not restrict filesystem, network, or
memory access, and it adds process-startup overhead to the first call.

## 3. Provider-independence auditing

### Reproduced finding

The previous interoperability schema counted only `passed` / `failed` cells:

```python
class InteropCell(_Model):
    ...
    status: TestStatus
    detail: str = ""

class InteropSummary(_Model):
    total: int = 0
    passed: int = 0
    ...
```

A `cryptography -> openssl` cell and a `liboqs -> cryptography` cell were
reported identically. The OpenSSL CLI provider also reconstructs raw private
keys through `cryptography`'s FIPS 203/204 implementation, so agreement between
the two providers is not independent implementation validation.

The last point was tested directly. A seed-only PKCS#8 container is not
accepted by OpenSSL 3.5.10 for any supported parameter set:

```text
ML-KEM-512  pkey rc=1  Could not find private key ...
ML-KEM-768  pkey rc=1  Could not find private key ...
ML-KEM-1024 pkey rc=1  Could not find private key ...
ML-DSA-44   pkey rc=1  Could not find private key ...
ML-DSA-65   pkey rc=1  Could not find private key ...
ML-DSA-87   pkey rc=1  Could not find private key ...
```

OpenSSL's real PKCS#8 output contains the expanded private key after the seed
(`SEQUENCE { OCTET STRING seed, OCTET STRING expanded-key }`). Reconstructing a
usable container from the seed alone would require reimplementing the FIPS
203/204 key-expansion algorithms, which this project deliberately does not do.
The `cryptography` dependency for raw-key import is therefore retained and
documented rather than hidden.

### Fix

`src/pqc_forge/models.py` adds `ProviderIndependence` with values `independent`,
`shared-backend`, `self`, and `unknown`. `InteropCell` gains `independence` and
`independence_detail`; `InteropSummary` gains `independent_passed`,
`shared_backend_passed`, and `self_passed`; `InteropReport` gains an
`independence` object with a `claim`, a plain-language `statement`, and the
shared components.

`src/pqc_forge/interop/matrix.py` classifies each pair:

- same provider → `self`;
- `cryptography` and `openssl` → `shared-backend` (OpenSSL libcrypto, plus
  `cryptography` key-conversion fallbacks);
- `liboqs` and an OpenSSL-backed provider → `independent` (with a caveat about
  shared utility dependencies);
- anything else → `unknown`.

The report-level claim is `independent` only when at least one passing cell is
independent. Otherwise it reports `shared-backend`, `self`, or `none`. CSV and
terminal output include the independence column and counts.

### Evidence

Linux container, `cryptography` + OpenSSL CLI 3.5.10:

```text
providers: ['cryptography', 'openssl']
summary: total=21 passed=20 unsupported=1 failed=0 errors=0
         independent_passed=0 shared_backend_passed=10 self_passed=10
independence.claim: shared-backend
```

Docker image, `cryptography` 51.0.1 + OpenSSL CLI 3.5.9:

```text
"claim": "shared-backend"
"independent_passed": 0
"shared_backend_passed": 10
"self_passed": 10
```

### Remaining limitation

No independent provider is present in the reference environments. The project
now says so explicitly instead of implying that cross-provider agreement is
independent validation.

## 4. Repository metadata

The following occurrences of `pqc-forge/pqc-forge` were replaced with
`shubhamcodesdev/PQC-Forge`:

- `pyproject.toml` (Homepage, Documentation, Issues, Security);
- `mkdocs.yml` (`repo_url`);
- `docs/installation.md` (clone command);
- `src/pqc_forge/reporting/renderers.py` (SARIF `informationUri`).

`git grep "pqc-forge/pqc-forge"` now matches only the historical note in
`CHANGELOG.md` that describes this correction; no live URL, package metadata,
or generated report uses the old organization.

## Verification

### Quality gate

Windows reference host:

```text
python -m pytest                203 passed, 5 skipped
python -m ruff check            All checks passed
python -m ruff format --check   All files formatted
python -m mypy src/pqc_forge    Success: no issues found in 51 source files
```

Linux container (`python:3.12-slim`, system OpenSSL 3.5.10):

```text
python -m pytest                208 passed
python -m ruff check            All checks passed
python -m ruff format --check   79 files already formatted
python -m mypy src/pqc_forge    Success: no issues found in 51 source files
```

The final release audit also re-ran the gate on Python 3.11 (208 passed) and
extended process isolation to known-answer vector operations. See
`docs/review/FINAL_RELEASE_AUDIT.md` for the complete final evidence.

### Packaging and CLI

- Wheel: `pqc_forge-0.1.0-py3-none-any.whl` (718,867 bytes) built with
  `python -m build --wheel`.
- Clean virtual environment installed from that wheel.
- `pqc-forge --version` → `pqc-forge 0.1.0`.
- `pqc-forge scan examples/sample-project --format json --no-save` → exit 0.
- `pqc-forge lab kat --algorithm ml-dsa --parameter-set ML-DSA-44 --format json --no-save`
  → exit 0.
- `pqc-forge interop run --algorithm ml-dsa --format json --no-save` → exit 0,
  `claim=self` (only `cryptography` is available on the Windows host).

### Docker

- `docker build -t pqc-forge:remediation .` succeeded.
- `doctor --json` reports `cryptography 51.0.1`, OpenSSL CLI 3.5.9 with 18
  capability groups, bundled vectors, and a writable data directory.
- `lab kat` and `interop run` both exited 0 inside the image.
- The image's interop report is `shared-backend` with 10 shared-backend and
  10 self cells, matching the host analysis.

## Files changed

| File | Change |
| --- | --- |
| `src/pqc_forge/tls/inspector.py` | OpenSSL `s_client` negotiation detection; support/negotiation split; local-group parsing |
| `src/pqc_forge/util/process.py` | New persistent process worker with timeout, crash, and tree cleanup |
| `src/pqc_forge/adversarial/harness.py` | Routes malformed operations through the worker; crash counting; fallback limitation |
| `src/pqc_forge/errors.py` | Adds `WorkerCrashed` |
| `src/pqc_forge/config.py` | Adds `adversarial.process_isolation` |
| `src/pqc_forge/models.py` | Adds independence enum and interop fields |
| `src/pqc_forge/interop/matrix.py` | Classifies provider pairs and summarizes independence |
| `src/pqc_forge/reporting/renderers.py` | CSV/terminal independence fields; corrected SARIF URL |
| `tests/unit/test_tls.py` | TLS parsing, negotiation, and support-probe tests |
| `tests/unit/test_process_worker.py` | Timeout, crash, restart, and descendant-cleanup tests |
| `tests/unit/test_adversarial.py` | Asserts process isolation is active and the thread fallback is reported |
| `tests/unit/test_interop.py` | Independence classification and summary tests |
| `pyproject.toml`, `mkdocs.yml`, `docs/installation.md` | Repository URL corrections |
| `docs/limitations.md`, `DEVELOPMENT_STATUS.md`, `CHANGELOG.md` | Updated claims and status |

## What was not done

- No independent provider was added; the interop report is still
  `shared-backend` in the reference environments.
- Raw-seed PKCS#8 reconstruction was investigated and rejected because OpenSSL
  requires the expanded private key. The `cryptography` conversion path remains.
- Functional tests, interop cells, and job timeouts still use the thread helper.
  Known-answer vector operations were moved to process isolation in the final
  audit; extending it further is a separate change with different performance
  and API trade-offs.
- TLS trust-chain validation and revocation checks remain out of scope.
