# Threat model

This document describes what PQC-Forge protects and what it does not. It is a
tool for engineering assurance, not a security boundary for the systems it
inspects.

## Assets

| Asset | Sensitivity |
| --- | --- |
| Source code and configuration being scanned | Potentially confidential; may contain secrets. |
| Reports | May contain file paths, evidence excerpts, and host metadata. |
| Provider private keys / seeds | Highly sensitive; generated in memory only. |
| Test vectors | Public; provenance integrity matters. |
| Local result database | May contain report history and paths. |
| Migration policy | May reveal organizational priorities. |

## Trust boundaries

1. **User → CLI.** Command-line input is untrusted and validated.
2. **CLI → filesystem.** Paths can escape the target via symlinks or `..`;
   traversal is constrained.
3. **CLI → provider.** Provider output is treated as data; capabilities are
   probed, not trusted from version strings.
4. **CLI → network.** Only the TLS inspector uses the network, and only when
   explicitly enabled and authorized.
5. **CLI → storage.** Report payloads are redacted and checked before being
   persisted.
6. **Reports → consumers.** JSON/HTML/SARIF consumers must treat report content
   as untrusted data (for example, do not execute snippets from evidence).

## Threats and controls

| Threat | Control | Residual risk |
| --- | --- | --- |
| Accidental secret disclosure in reports | Private-key block redaction, assignment/token redaction, evidence truncation, storage refusal of private-key markers | Novel secret formats may evade heuristics. Review reports before sharing. |
| Scanning outside the intended tree | Symlinks not followed by default; resolved paths; excluded dirs/globs | Hard links and bind mounts are not detected. |
| Denial of service via huge inputs | File-size, file-count, finding-count, iteration, timeout, and chain-depth limits | Large repositories can still consume time up to configured limits. |
| Malicious provider/library | Providers are local Python/C dependencies; results are treated as data | A compromised provider can execute arbitrary code in-process. Use trusted builds. |
| Network scanning abuse | External TLS inspection disabled by default; explicit authorization flag; loopback exception | A user can authorize a target they do not own. The flag is an attestation, not a technical authorization system. |
| Report injection (HTML/SARIF/CSV) | Jinja2 autoescaping; no scripts in HTML; structured serialization; CSV quoting | Downstream consumers may still mishandle fields. |
| Untrusted report input | Schema validation; type checking; size limits on evidence | JSON parsers can be memory-intensive for very large files. |
| Local data exposure | SQLite file permissions inherited from the platform/data dir | The store is not encrypted at rest. Use OS disk encryption for sensitive environments. |
| Supply-chain tampering | Pinned vector revision and hashes; dependencies declared with bounds | Dependency installation is not verified against a lockfile by default. Use a lockfile in production. |
| Timing/side-channel leakage | Out of scope; provider libraries are responsible | PQC-Forge does not perform side-channel evaluation. |
| Fault injection | Out of scope | PQC-Forge does not perform hardware fault attacks. |

## Non-goals

- Proving a system is quantum-safe.
- Certifying a cryptographic module (FIPS 140-3, Common Criteria).
- Side-channel, fault-injection, or physical security testing.
- Penetration testing of remote TLS services.
- Discovering every cryptographic use in dynamically generated code.
- Protecting the host from a malicious local provider dependency.

## Deployment guidance

- Run PQC-Forge in a dedicated virtual environment.
- Scan only directories you are authorized to inspect.
- Keep the local SQLite store on an encrypted volume if reports are sensitive.
- Restrict who can modify configuration and policy files.
- Review the `limitations` and `skipped` fields before using results in a
  decision.
- Pin dependencies and verify release artifacts in regulated environments.
- Never paste private keys into issues, reports, or chat.

## Reporting a vulnerability

See [SECURITY.md](https://github.com/shubhamcodesdev/PQC-Forge/blob/main/SECURITY.md). Do not open a public issue for a suspected
vulnerability.
