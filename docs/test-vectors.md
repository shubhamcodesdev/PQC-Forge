# Test vectors

## Principle

PQC-Forge does not generate cryptographic test vectors. Every known-answer
test uses values copied byte-for-byte from an authoritative source. If a
parameter set or operation is unavailable, the result is `unsupported` or
`skipped`, never `passed`.

## Source

All bundled vectors come from the NIST **ACVP-Server** repository:

- Repository: <https://github.com/usnistgov/ACVP-Server>
- Pinned revision: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- Directory: `gen-val/json-files/`
- Retrieved: 2026-12-03

Each normalized file records:

- `provenance.source`, `url`, `revision`, `retrieved_at`, `license`;
- the SHA-256 of the original prompt and expected-results files;
- notes describing the deterministic subset selection.

The normalization/import logic is in `src/pqc_forge/lab/acvp.py`. The
reproducible fetch/curation helper is `tools/fetch_acvp_vectors.py`.

## Bundled sets

| File | Algorithm | Cases | Notes |
| --- | --- | ---: | --- |
| `ml-kem-keygen.json` | ML-KEM | 9 | Key generation from `d || z`; expected `ek`. |
| `ml-kem-decap.json` | ML-KEM | 18 | Decapsulation; some cases require full `dk` and are skipped by seed-only backends. |
| `ml-dsa-keygen.json` | ML-DSA | 9 | Key generation from a 32-byte seed; expected `pk`. |
| `ml-dsa-sigver.json` | ML-DSA | 6 | Pure external signature verification; 9 groups skipped. |
| `slh-dsa-keygen.json` | SLH-DSA | 12 | Key generation from `skSeed || skPrf || pkSeed`. |
| `slh-dsa-sigver.json` | SLH-DSA | 12 | Pure signature verification. |

Case counts include cases that a particular provider may skip. The report
always separates `passed`, `failed`, `skipped`, `unsupported`, and `errors`.

## Selection and skipping

The curated subsets select the first tests of each supported ACVP test group
deterministically. Groups are skipped when:

- the operation is not supported by the provider interface (for example
  deterministic encapsulation/signing without explicit randomness);
- the group requires an internal signature interface and a `mu` API;
- the group is pre-hash and `include_pre_hash` is false;
- the provider cannot import the key format (for example full ACVP `dk`
  decapsulation keys into a seed-only backend).

Skipped groups are listed with a reason in the import report and, where
relevant, in the test report. They are not silently converted to passes.

## Field normalization

- ML-KEM key generation expected public key field: `ek` (not `pk`).
- ML-DSA and SLH-DSA key generation expected public key field: `pk`.
- SLH-DSA seed: `skSeed || skPrf || pkSeed`.
- SLH-DSA parameter-set names use a lowercase suffix, e.g.
  `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-256f`.

## Importing new vectors

```bash
pqc-forge vectors import \
  ML-KEM-keyGen-FIPS203-prompt.json \
  ML-KEM-keyGen-FIPS203-expectedResults.json \
  --name "ML-KEM-keyGen-FIPS203" \
  --output src/pqc_forge/data/vectors/ml-kem-keygen.json \
  --source "NIST ACVP-Server" \
  --url "https://github.com/usnistgov/ACVP-Server/tree/<commit>/gen-val/json-files/ML-KEM-keyGen-FIPS203" \
  --revision "<commit>" \
  --license "NIST public repository; see source repository for terms"
```

The importer:

1. parses prompt and expected results;
2. maps groups to keygen/encapsulate/decapsulate/sign/verify;
3. copies hex values without rewriting;
4. records source-file SHA-256 hashes in provenance notes;
5. reports imported and skipped groups.

## Verifying provenance

```bash
pqc-forge vectors list --json
pqc-forge lab kat -a ml-kem --format json
```

To verify a file's integrity independently, hash the original ACVP files and
compare with the hashes embedded in the provenance notes. The bundled vectors
are data, not code; review changes to them like code changes.

## Important caveat

Passing known-answer tests demonstrates agreement with the selected vectors on
the exercised paths. It does not prove side-channel resistance, constant-time
behavior, absence of memory-safety defects, or FIPS validation.

Synthetic fixtures under `tests/fixtures/acvp/` exist only to test the importer
and are explicitly **not** cryptographic test vectors.
