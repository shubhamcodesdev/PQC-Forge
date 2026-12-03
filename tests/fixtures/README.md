# Test fixtures

These files support deterministic tests and CI examples.

- `reports/minimal-inventory.json` is a hand-written, schema-valid inventory
  report. It contains no key material and is not derived from a real scan.
- `acvp/` contains a deliberately synthetic ACVP-shaped prompt/expected pair.
  It exists only to exercise the importer's parsing and provenance-recording
  logic. **It is not a cryptographic test vector and must never be used to
  validate an implementation.** The real, authoritative vectors live under
  `src/pqc_forge/data/vectors/` and carry NIST provenance.
- `policies/` contains example migration policy files used in documentation
  and tests.
