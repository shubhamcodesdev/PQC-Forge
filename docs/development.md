# Development

## Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Quality gate

```bash
python -m pytest
python -m ruff check src tests tools benchmarks
python -m ruff format --check src tests tools benchmarks
python -m mypy src/pqc_forge
```

The test suite is organized as:

| Path | Purpose |
| --- | --- |
| `tests/unit` | Pure logic, providers, scanner, lab, reports, storage, CLI. |
| `tests/integration` | End-to-end engine composition, CLI workflows, fixture import. |
| `tests/security` | Authorization, redaction, path safety, resource limits. |
| `tests/fixtures` | Hand-written schema fixtures and synthetic importer fixtures. |

Optional dependencies cause graceful skips:

- Hypothesis-based property tests skip if Hypothesis is absent.
- Symlink tests skip when the platform cannot create symlinks.
- OpenSSL/liboqs/Atheris tests skip or report unavailable when absent.

## Adding an inventory rule

1. Add a `_rule(...)` entry in `src/pqc_forge/inventory/rules.py`.
2. Use a unique, stable `id` (for example `classical.rsa.generic`).
3. Set family, algorithm class, quantum risk, context, and confidence.
4. Add a test in `tests/unit/test_inventory.py` with a small synthetic project.
5. Re-run the scanner against this repository and check for false positives.

Rules are compiled once. A rule must not depend on file contents outside the
scanned line; the scanner matches per line for deterministic evidence.

## Adding a provider

1. Subclass `Provider` in `src/pqc_forge/providers/`.
2. Implement `probe()` with a real round trip; do not infer from versions.
3. Normalize names with `canonical_algorithm`/`canonical_parameter_set`.
4. Raise `UnsupportedCapability` or `ProviderUnavailable` with safe messages.
5. Register the factory in `providers/registry.py` or publish an entry point in
   the `pqc_forge.providers` group.
6. Add unit tests for probe, round trips, negative inputs, and unsupported
   cases. Add the provider to `docs/providers.md`.

## Adding a report type

1. Define a Pydantic model in `models.py` with `schema_version` and
   `report_type`.
2. Register it in `reporting/schemas.py`.
3. Add JSON/HTML/SARIF/CSV/terminal rendering as appropriate.
4. Add schema round-trip tests.
5. Document the format and bump `CHANGELOG.md` if the schema changes.

## Test-vector changes

Vector files are data with provenance. Do not edit hex values. Re-import from
the pinned ACVP revision with `tools/fetch_acvp_vectors.py` or
`pqc-forge vectors import`, and include the new source hashes. Review vector
changes with the same rigor as code.

## Style

- Python 3.11+, type hints on public functions.
- Ruff for lint and formatting; mypy strict for `src/pqc_forge`.
- Prefer explicit imports and typed errors from `errors.py`.
- Never log or serialize private keys or unredacted evidence.
- Keep reports deterministic: sort where order is not meaningful, and use
  stable IDs derived from content.

## Documentation

Docs live in `docs/` and are linked from the README. Update:

- `docs/cli-reference.md` for CLI changes;
- `docs/limitations.md` for new constraints;
- `docs/architecture.md` for new modules;
- `CHANGELOG.md` for user-visible changes.

## Release checklist

1. Update `version` in `pyproject.toml` and `src/pqc_forge/__init__.py`.
2. Update `CHANGELOG.md` and `DEVELOPMENT_STATUS.md`.
3. Run the full quality gate.
4. Build: `python -m build`.
5. Verify the wheel in a clean virtual environment.
6. Tag the release and attach artifacts.
7. Publish the GitHub release with limitations and provenance notes.

## Project layout

```text
src/pqc_forge/        runtime package
  core/               context, orchestration, gates
  inventory/          rules + scanner
  lab/                vectors, ACVP import, KAT/functional runner
  providers/          provider interface + implementations
  interop/            matrix
  adversarial/        negative suite + fuzz harness
  benchmark/          stats + runner
  tls/                certificates + inspector
  migration/          policies + assessor
  reporting/          schemas + renderers + HTML template
  storage/            SQLite result store
  util/               paths, redaction, timing, platform, temp files
tests/                unit, integration, security, fixtures
tools/                vector fetch/curation
docs/                 user and developer documentation
examples/             sample configs, policies, and vulnerable code
benchmarks/           benchmark guidance and example configuration
```
