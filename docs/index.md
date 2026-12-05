# PQC-Forge documentation

PQC-Forge is a local-first platform for post-quantum cryptography engineering
and assurance. It finds cryptographic exposure, tests real implementations,
checks interoperability, fuzzes inputs, benchmarks operations, inspects TLS,
and assesses migration readiness.

Start here:

1. [Installation](installation.md) — install, configure, and verify.
2. [Quick start](https://github.com/shubhamcodesdev/PQC-Forge#quick-start) - run the common commands.
3. [CLI reference](cli-reference.md) — every command and exit code.
4. [Architecture](architecture.md) — modules, data flow, and design rules.
5. [Providers](providers.md) — how capabilities are probed.
6. [Test vectors](test-vectors.md) — authoritative provenance and skips.
7. [Migration guide](migration-guide.md) — inventory → verification → policy.
8. [Benchmarks](benchmarks.md) — methodology and interpretation.
9. [Threat model](threat-model.md) — assets, boundaries, and controls.
10. [Limitations](limitations.md) — read before relying on results.
11. [Development](development.md) — contributing and release process.

## Core guarantees

- No cryptographic primitives are implemented in this repository.
- Test vectors come from authoritative sources with recorded provenance.
- Capabilities are advertised only after a real probe.
- External TLS inspection is disabled unless explicitly authorized.
- Reports are versioned, redacted, and accompanied by limitations.
- Everything runs locally; there are no uploads or telemetry.

## Getting help

- Usage questions: open a discussion or issue.
- Bugs: use the issue template and include `pqc-forge doctor --json`.
- Security reports: follow [SECURITY.md](https://github.com/shubhamcodesdev/PQC-Forge/blob/main/SECURITY.md), not a public issue.
