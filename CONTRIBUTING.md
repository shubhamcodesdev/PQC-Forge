# Contributing to PQC-Forge

Thanks for helping improve post-quantum engineering tooling.

## Before you start

- Read [Limitations](docs/limitations.md). We prefer honest gaps over
  impressive-sounding claims.
- Search existing issues and discussions.
- For large changes, open an issue describing the problem, approach, and
  compatibility impact before writing code.
- Security issues follow [SECURITY.md](SECURITY.md), not public issues.

## Development setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Quality gate

All changes must pass:

```bash
python -m pytest
python -m ruff check src tests tools benchmarks
python -m ruff format --check src tests tools benchmarks
python -m mypy src/pqc_forge
```

Optional dependencies (OpenSSL PQC, liboqs, Atheris) may be absent; tests must
skip cleanly or report unavailability. Do not make the core test suite depend
on a network connection.

## Guidelines

### Correctness and honesty

- Never fabricate cryptographic results, test vectors, or capabilities.
- Do not describe a skipped or unsupported test as a pass.
- Preserve provenance when touching vectors; re-import from the pinned
  authoritative revision instead of editing hex values.
- State limitations in reports and docs when adding a feature.

### Security

- Validate all paths and user input.
- Do not follow symlinks by default; refuse escapes.
- Enforce size, count, iteration, and timeout limits.
- Never log or serialize private keys or unredacted secrets.
- Keep external network access opt-in and authorized.
- Use typed errors from `src/pqc_forge/errors.py` and stable exit codes.

### Code style

- Python 3.11+ with type hints on public functions.
- Ruff formatting and linting; mypy strict for the package.
- Prefer small, typed functions and explicit imports.
- Keep report output deterministic where order is not meaningful.

### Tests

- Add unit tests for logic and error paths.
- Add integration tests for cross-module behavior.
- Add security tests for authorization, redaction, and path safety.
- Use `tmp_path` for mutable files; never touch the developer's real data
  directory.
- Property tests are welcome; they must skip if Hypothesis is absent.

### Documentation

Update the relevant docs and `CHANGELOG.md` for user-visible changes. New CLI
options belong in `docs/cli-reference.md`; new constraints belong in
`docs/limitations.md`.

## Commit messages

Use a clear imperative summary, for example:

```text
scan: fix custom rule override
providers: probe ML-KEM-512 without assuming support
docs: clarify SLH-DSA skip behavior
```

Group related changes. Avoid mixing large refactors with behavioral changes.

## Pull requests

Include:

- what changed and why;
- how it was tested, including commands and environment;
- user-visible or schema changes;
- new limitations, if any;
- linked issue, if applicable.

Maintainers may ask for a smaller change or additional evidence. We prioritize
correctness, safety, and honest reporting over feature count.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
