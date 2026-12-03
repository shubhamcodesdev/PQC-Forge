# Limitations

PQC-Forge is useful precisely because it states what it cannot do. This page
is the canonical list. Report-level `limitations` fields contain the subset
relevant to each run.

## Provider and algorithm coverage

- Coverage depends on the installed backend. In the reference environment,
  `cryptography` 49.0.0 / OpenSSL 4.0.1 exposes ML-KEM-768, ML-KEM-1024, and
  ML-DSA-44/65/87.
- **ML-KEM-512 is not available** in that backend. It is reported as
  unsupported, not simulated.
- **SLH-DSA is not available** in that backend. Bundled SLH-DSA vectors are
  therefore reported as unsupported/skipped until a provider exposes it.
- OpenSSL CLI support requires an OpenSSL 3.5+ build with PQC support and a
  round-trip probe. Many system OpenSSL builds do not qualify.
- liboqs is optional and is a research provider. Its results are not evidence
  of validation.
- Atheris is optional, Linux-only, and not installed by default.

## Known-answer tests

- Bundled vectors are a curated subset, not the complete ACVP suite.
- ML-KEM decapsulation vectors provide a full `dk`. The `cryptography` provider
  imports FIPS 203 seed-form private keys, so those cases are reported as
  unsupported rather than guessed.
- ML-DSA groups that require an internal signature interface or a pre-hash
  `mu` API are skipped.
- Deterministic encapsulation and signing are skipped because the provider
  interface does not expose caller-supplied randomness.
- Passing KATs does not prove side-channel resistance, constant-time behavior,
  memory safety, or FIPS validation.
- A skipped case is an open question, not a pass.

## Inventory scanning

- Detection is regex-based and heuristic. It does not perform data-flow
  analysis, type inference, constant propagation, or dynamic dispatch
  resolution.
- Wrapper libraries, custom protocols, binary blobs, generated code, and
  minified assets may be missed or misclassified.
- Evidence can include only a short redacted excerpt. A finding is a pointer
  for review, not proof that a primitive is reachable or exploitable.
- Confidence values are heuristic. `1.0` does not mean "confirmed in
  production".
- Suppression comments can hide real usage if misused. Suppressions are counted
  and reasoned but not otherwise verified.
- Symlinks are not followed by default. Hard links and mounts are not detected.
- Secret redaction is pattern-based. Novel or encoded secrets may evade it.
  Review reports before sharing.

## Interoperability

- With only one provider, the matrix is self-interoperability. It verifies
  internal round trips and negative cases, not independent implementation
  agreement.
- Two providers agreeing is evidence, not proof of correctness.
- Provider-specific key encodings can prevent cross-provider tests; those cells
  are reported as unsupported/skipped.

## Adversarial testing and fuzzing

- The built-in fuzzer is a deterministic mutational harness, not a coverage-guided
  fuzzer.
- It exercises local in-process calls only. It does not test remote services,
  network stacks, or hardware.
- Timeouts in Python threads cannot forcibly stop a stuck call; the process may
  remain contaminated after a timeout.
- Absence of findings in a short campaign is weak evidence. Increase iterations
  and use Atheris where appropriate, while understanding its limits.
- The tool does not perform side-channel, fault-injection, or physical testing.

## TLS inspection

- The inspector parses the leaf certificate. It does not build or validate a
  full trust chain, perform revocation checks, or replicate browser hostname
  verification.
- It requests a single connection. The negotiated group/cipher is what that
  server chose for that connection, not a complete policy enumeration.
- Hybrid/PQC classification is based on the negotiated group name. New or
  vendor-specific names may be classified conservatively.
- External inspection requires explicit configuration and authorization. The
  flag is an attestation by the operator, not proof of authorization.
- Results can change with server configuration, load balancers, SNI, and
  middleboxes.

## Migration assessment

- Readiness levels and priorities are qualitative, rubric-based heuristics.
- They are derived from inventory counts and policy rules, not from
  exploitability, data sensitivity, or business impact analysis.
- Policies are strict but simple; complex organizational requirements may need
  separate governance.
- The assessment does not produce a numeric risk score, and users should not
  invent one from the qualitative fields without documenting their method.

## Benchmarks

- Timings are machine-specific and affected by load, CPU frequency, Python GC,
  virtualization, and provider build.
- Memory measurement is best-effort and process-wide.
- Benchmarks are not a security property and must not be used to claim one
  algorithm is "safer" than another.

## Storage and reporting

- The SQLite store is not encrypted at rest.
- Reports may contain file paths and redacted evidence; treat them as
  potentially sensitive.
- HTML reports intentionally contain no scripts. They are static documents.
- SARIF support is limited to inventory and migration reports.
- Schema validation catches structural errors, not semantic mistakes in a
  provider or scanner.

## Platform and packaging

- Primary development is on Windows and Linux with CPython 3.11–3.13.
- macOS is supported by the code paths but is not continuously exercised in
  this repository's reference environment.
- Symlink tests skip on Windows without Developer Mode or elevation.
- The Docker image contains the runtime, not optional OpenSSL/liboqs/Atheris
  extras unless you extend it.

## Non-goals

PQC-Forge does not certify, attest, or guarantee that a system is
post-quantum-safe. It provides reproducible evidence to support engineering
review. Use it alongside protocol analysis, code review, dependency review, and
specialist cryptographic expertise.
