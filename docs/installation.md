# Installation

## Requirements

- Python 3.11, 3.12, or 3.13
- A C-capable platform is not required for the default provider, because
  `cryptography` ships wheels with its own OpenSSL backend.
- Optional: OpenSSL 3.5+ with PQC support, liboqs-python, and Atheris (Linux).

## Install from source

```bash
git clone https://github.com/shubhamcodesdev/PQC-Forge.git
cd pqc-forge
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Without the `dev` extra, install the runtime only:

```bash
python -m pip install -e .
```

Verify the command is on `PATH`:

```bash
pqc-forge --version
pqc-forge doctor
```

## Optional providers

### OpenSSL CLI

PQC-Forge never assumes a version string implies support. It runs a real
key-generation/encapsulation or signing round trip against the `openssl`
binary. Install an OpenSSL 3.5+ build that advertises ML-KEM and/or ML-DSA,
then point the configuration at it if it is not on `PATH`:

```toml
[providers]
openssl_path = "C:/OpenSSL/bin/openssl.exe"
```

### liboqs-python

```bash
python -m pip install -e ".[liboqs]"
```

The provider is optional and is labelled a **research provider**. Do not treat
liboqs results as evidence of FIPS validation.

### Atheris

```bash
python -m pip install -e ".[fuzz]"
```

Atheris is Linux-only. On other platforms, the `builtin` mutational engine
remains available and the Atheris engine reports an actionable error.

## Configuration

Configuration is strict TOML. Unknown keys are rejected so that a typo cannot
silently disable a security control.

Load order (highest precedence first):

1. `--config /path/to/file.toml`
2. `PQC_FORGE_CONFIG` environment variable
3. `./pqc-forge.toml`
4. `./.pqc-forge.toml`
5. Platform config directory (`%APPDATA%\pqc-forge\config.toml`,
   `~/Library/Application Support/pqc-forge/config.toml`, or
   `${XDG_CONFIG_HOME:-~/.config}/pqc-forge/config.toml`)
6. Built-in defaults

Create a complete default file:

```bash
pqc-forge config init pqc-forge.toml
pqc-forge config show
pqc-forge config validate pqc-forge.toml
```

### Important settings

| Section | Key | Default | Purpose |
| --- | --- | --- | --- |
| `general` | `data_dir` | platform data dir | SQLite store and generated data |
| `general` | `output_dir` | `pqc-forge-output` | Default report directory |
| `general` | `offline` | `false` | Refuse network-dependent operations |
| `scan` | `max_file_size_bytes` | 1 MiB | Skip larger files |
| `scan` | `max_files` | 20,000 | Bound scan work |
| `scan` | `follow_symlinks` | `false` | Avoid escapes and cycles |
| `scan` | `min_confidence` | 0.35 | Drop low-confidence heuristics |
| `providers` | `enabled` | `cryptography`, `openssl`, `liboqs` | Discovery order |
| `providers` | `probe_timeout_seconds` | 10 | Bound provider probing |
| `lab` | `vector_dir` | bundled vectors | Override with `PQC_FORGE_VECTOR_DIR` |
| `lab` | `process_isolation` | `true` | Run untrusted KAT vector operations in a worker process |
| `benchmark` | `trials` | 50 | Samples per operation |
| `benchmark` | `outlier_method` | `iqr` | `none` or `iqr` |
| `tls` | `allow_external` | `false` | External inspection is opt-in |
| `tls` | `require_authorization` | `true` | Require `--authorized` |
| `adversarial` | `process_isolation` | `true` | Run malformed operations in a worker process |
| `adversarial` | `timeout_seconds` | 5 | Bound each malformed operation |
| `storage` | `enabled` | `true` | Local SQLite history |

The full list is documented in [`src/pqc_forge/config.py`](https://github.com/shubhamcodesdev/PQC-Forge/blob/main/src/pqc_forge/config.py)
and printed by `pqc-forge config init`.

## Docker

```bash
docker build -t pqc-forge .
docker run --rm -v "$PWD:/workspace" pqc-forge scan /workspace --format json --no-save
```

The container runs as an unprivileged user. Mount a host directory only when
you intend to scan it; no data leaves the container.

## Troubleshooting

**`pqc-forge` is not recognized.** Activate the virtual environment or invoke
`python -m pqc_forge.cli`. On Windows, ensure the Python `Scripts` directory is
on `PATH`.

**A provider is unavailable.** Run `pqc-forge doctor --json` and inspect the
`error` field. `cryptography` must be installed for the default provider;
OpenSSL and liboqs are optional.

**SLH-DSA or ML-KEM-512 is unsupported.** Support depends on the backend build.
PQC-Forge reports unsupported parameter sets instead of simulating them. See
[Limitations](limitations.md).

**Tests skip symlink checks.** Creating symlinks on Windows requires Developer
Mode or elevated privileges. The tests skip rather than fail.
