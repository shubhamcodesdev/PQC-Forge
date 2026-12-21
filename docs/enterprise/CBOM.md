# CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)

PQC-Forge supports exporting and validating standardized **CycloneDX 1.6** Cryptographic Bills of Materials (CBOMs) in JSON format (`http://cyclonedx.org/schema/bom-1.6.schema.json`).

## Specification alignment

Each exported CBOM uses:

- `bomFormat`: `"CycloneDX"`
- `specVersion`: `"1.6"`
- `$schema`: `"http://cyclonedx.org/schema/bom-1.6.schema.json"`
- `serialNumber`: `"urn:uuid:<uuid>"` (UUIDv5 derived from canonical content when `--deterministic` is enabled)
- `components`:
  - `type: "cryptographic-asset"` with `cryptoProperties` for:
    - `assetType: "algorithm"` (`algorithmProperties`: `primitive`, `parameterSetIdentifier`, `mode`, `cryptoFunctions`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`, and `oid` when known).
    - `assetType: "protocol"` (`protocolProperties`: `type`, `version`, `cipherSuites`).
    - `assetType: "certificate"` (`certificateProperties`: `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `certificateFormat`, `certificateExtension`).
    - `assetType: "related-crypto-material"` (`relatedCryptoMaterialProperties`: `type`, `size`, `algorithmRef`).
  - `type: "library"` for cryptographic dependency manifest references.
- `evidence.occurrences`: Preserves file path, line, column offset, rule ID, and redacted evidence excerpt.
- `dependencies`: Links the target application component to discovered assets, protocols to cipher/key-exchange algorithms and certificates, and certificates to signature algorithms and public keys.

## Honesty and missing metadata

- PQC-Forge **never fabricates** missing cryptographic parameters.
- Unrecognized or custom algorithms are emitted with `primitive: "unknown"`, without invented OIDs, key sizes, or `nistQuantumSecurityLevel` values.
- Scan and TLS limitations are preserved in `metadata.properties` (`pqc-forge:limitation:*`).

## CLI usage

Scan a repository and export a deterministic CycloneDX 1.6 CBOM:

```bash
pqc-forge cbom export /path/to/repo --output cbom.json
```

Convert an existing PQC-Forge JSON report (`inventory`, `tls`, or `migration`):

```bash
pqc-forge cbom export inventory.json --from-report --output cbom.json
```

Validate a CBOM JSON file against CycloneDX 1.6 rules:

```bash
pqc-forge cbom validate cbom.json
pqc-forge cbom validate cbom.json --json
```

Exit code `0` indicates valid; exit code `3` (`VALIDATION_FAILED`) indicates schema or semantic errors.

## Limitations

- Validation is performed by PQC-Forge's built-in CycloneDX 1.6 structural and semantic validator (`src/pqc_forge/cbom/validator.py`) without requiring external `jsonschema` packages at runtime.
- Inventory-derived CBOMs inherit the heuristic, line-oriented nature of the regex scanner.
- Runtime key sizes for generic references (e.g., `RSA` without an explicit bit-length in the matched line) are omitted rather than guessed.
