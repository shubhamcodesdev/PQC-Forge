# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes (beta) |

## Reporting a vulnerability

Please **do not** open a public issue for a suspected vulnerability.

Report privately to the maintainers using GitHub's private vulnerability
reporting for this repository, or email the address listed in the repository
profile. Include:

- a description of the issue and affected component;
- reproduction steps or a minimal proof of concept;
- the version, platform, and `pqc-forge doctor --json` output;
- impact assessment (for example secret disclosure, path escape, denial of
  service, authorization bypass).

Do not include private keys, real credentials, customer data, or unredacted
production reports. Redact evidence excerpts.

We aim to acknowledge reports within 3 business days and to provide a
remediation plan within 10 business days. Timelines may vary for complex
issues. We will credit reporters who wish to be acknowledged.

## Scope

In scope:

- authorization bypass in TLS inspection;
- path traversal or symlink escape in scanning or report writing;
- secret/private-key disclosure in reports, logs, or the result store;
- denial of service that bypasses configured limits;
- report injection in HTML/SARIF/CSV consumers;
- incorrect capability claims (reporting an algorithm as available when it is
  not, or a test as passed when it did not run);
- provenance or integrity flaws in bundled test vectors.

Out of scope:

- vulnerabilities in upstream `cryptography`, OpenSSL, liboqs, Atheris, or
  other dependencies (report them upstream, but tell us if PQC-Forge's usage
  makes them worse);
- side-channel, fault-injection, or physical attacks;
- issues that require a malicious local provider package with code execution
  (the tool runs dependencies in-process by design; document the risk instead);
- results that are "wrong" solely because a heuristic scanner missed a
  dynamically constructed algorithm reference;
- social engineering.

## Security design

- External TLS inspection is denied by default and requires both
  `tls.allow_external = true` and `--authorized`.
- File traversal does not follow symlinks by default and honours size/count
  limits.
- Reports redact private-key blocks, credentials, tokens, and common secret
  assignments. The result store refuses payloads containing private-key
  markers.
- No telemetry, uploads, or remote execution.
- Adversarial testing is in-process only.

See [Threat model](docs/threat-model.md) and [Limitations](docs/limitations.md).

## Safe harbor

We support good-faith security research on PQC-Forge itself. Do not test
external systems with PQC-Forge unless you are authorized to do so. Use
loopback or systems you own. Follow applicable law and your organization's
policies.
