"""Strict, layered configuration for PQC-Forge.

Configuration precedence (highest first):

1. Explicit path passed on the command line.
2. ``PQC_FORGE_CONFIG`` environment variable.
3. ``./pqc-forge.toml`` then ``./.pqc-forge.toml``.
4. Platform user configuration directory (``pqc-forge/config.toml``).
5. Built-in defaults.

Only TOML is supported. Unknown keys are rejected so that typos cannot
silently disable security controls.
"""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .errors import ConfigError

CONFIG_ENV_VAR = "PQC_FORGE_CONFIG"
CONFIG_FILENAME = "pqc-forge.toml"
SCHEMA_VERSION = 1


def default_data_dir() -> Path:
    """Return the platform-appropriate directory for persistent results."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return Path(base) / "pqc-forge"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "pqc-forge"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "pqc-forge"
    return Path.home() / ".local" / "share" / "pqc-forge"


def default_config_dir() -> Path:
    """Return the platform-appropriate directory for user configuration."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        if base:
            return Path(base) / "pqc-forge"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "pqc-forge"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "pqc-forge"
    return Path.home() / ".config" / "pqc-forge"


def default_vector_dir() -> Path:
    """Return the bundled vector directory (or a local override)."""
    override = os.environ.get("PQC_FORGE_VECTOR_DIR")
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parent / "data" / "vectors"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class GeneralConfig(_Section):
    """Process-wide behavior."""

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["text", "json"] = "text"
    data_dir: Path = Field(default_factory=default_data_dir)
    output_dir: Path = Path("pqc-forge-output")
    offline: bool = False
    max_workers: int = Field(default=4, ge=1, le=64)
    color: bool = True

    @field_validator("data_dir", "output_dir")
    @classmethod
    def _expand(cls, value: Path) -> Path:
        return value.expanduser()


class ScanConfig(_Section):
    """Inventory scanner limits and exclusions."""

    max_file_size_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1024 * 1024)
    max_files: int = Field(default=20_000, ge=1, le=1_000_000)
    max_findings: int = Field(default=100_000, ge=1)
    follow_symlinks: bool = False
    include_hidden: bool = False
    python_ast: bool = True
    elf_binary: bool = True
    pe_binary: bool = True
    macho_binary: bool = True
    min_confidence: float = Field(default=0.35, ge=0.0, le=1.0)
    excluded_dirs: list[str] = Field(
        default_factory=lambda: [
            ".git",
            ".hg",
            ".svn",
            "node_modules",
            "vendor",
            "target",
            "dist",
            "build",
            ".venv",
            "venv",
            "env",
            "__pycache__",
            ".mypy_cache",
            ".ruff_cache",
            ".pytest_cache",
            ".tox",
            ".idea",
            ".vscode",
            "coverage",
            "site-packages",
        ]
    )
    excluded_globs: list[str] = Field(
        default_factory=lambda: [
            "*.min.js",
            "*.min.css",
            "*.map",
            "*.lock",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "Cargo.lock",
            "go.sum",
            "*.pem",
            "*.key",
            "*.p12",
            "*.pfx",
            "*.jks",
            "*.keystore",
            "*.der",
            "*.crt",
        ]
    )


class ProvidersConfig(_Section):
    """Provider discovery and probing."""

    enabled: list[str] = Field(default_factory=lambda: ["cryptography", "openssl", "liboqs"])
    openssl_path: str | None = None
    liboqs_path: str | None = None
    probe_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    load_entry_points: bool = True


class LabConfig(_Section):
    """PQC test laboratory behavior."""

    vector_dir: Path = Field(default_factory=default_vector_dir)
    run_kat: bool = True
    run_functional: bool = True
    run_negative: bool = True
    max_negative_cases: int = Field(default=32, ge=1, le=10_000)
    allow_generated_regression_vectors: bool = True
    process_isolation: bool = True

    @field_validator("vector_dir")
    @classmethod
    def _expand(cls, value: Path) -> Path:
        return value.expanduser()


class InteropConfig(_Section):
    """Cross-provider interoperability testing."""

    include_self_interop: bool = True
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    algorithms: list[str] = Field(default_factory=lambda: ["ml-kem", "ml-dsa"])


class BenchmarkConfig(_Section):
    """Reproducible performance measurement."""

    warmup_iterations: int = Field(default=10, ge=0, le=10_000)
    trials: int = Field(default=50, ge=1, le=100_000)
    timeout_seconds: float = Field(default=60.0, gt=0, le=3600)
    measure_memory: bool = True
    outlier_method: Literal["none", "iqr"] = "iqr"
    iqr_multiplier: float = Field(default=1.5, gt=0, le=10)


class AdversarialConfig(_Section):
    """Malformed-input and fuzz testing limits."""

    max_iterations: int = Field(default=1_000, ge=1, le=1_000_000)
    timeout_seconds: float = Field(default=5.0, gt=0, le=300)
    max_input_size_bytes: int = Field(default=65_536, ge=1, le=16 * 1024 * 1024)
    seed: int = 0
    corpus_dir: Path = Path("fuzz-corpus")
    use_atheris: bool = True
    process_isolation: bool = True

    @field_validator("corpus_dir")
    @classmethod
    def _expand(cls, value: Path) -> Path:
        return value.expanduser()


class TlsConfig(_Section):
    """TLS inspection safety and timeouts."""

    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    allow_external: bool = False
    require_authorization: bool = True
    max_certificate_chain: int = Field(default=10, ge=1, le=100)
    server_name_indication: bool = True


class ReportingConfig(_Section):
    """Report rendering defaults."""

    default_format: Literal["terminal", "json", "html", "sarif", "csv"] = "terminal"
    include_evidence: bool = True
    redact_secrets: bool = True
    max_evidence_chars: int = Field(default=240, ge=32, le=4096)


class MigrationConfig(_Section):
    """Migration assessment policy."""

    policy_file: Path | None = None
    require_pqc_for_public_key: bool = False
    include_dependency_readiness: bool = True

    @field_validator("policy_file")
    @classmethod
    def _expand(cls, value: Path | None) -> Path | None:
        return value.expanduser() if value else None


class StorageConfig(_Section):
    """SQLite persistence."""

    enabled: bool = True
    path: Path = Field(default_factory=lambda: default_data_dir() / "pqc-forge.sqlite3")

    @field_validator("path")
    @classmethod
    def _expand(cls, value: Path) -> Path:
        return value.expanduser()


class ForgeConfig(_Section):
    """Root configuration object."""

    schema_version: int = SCHEMA_VERSION
    general: GeneralConfig = Field(default_factory=GeneralConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    providers: ProvidersConfig = Field(default_factory=ProvidersConfig)
    lab: LabConfig = Field(default_factory=LabConfig)
    interop: InteropConfig = Field(default_factory=InteropConfig)
    benchmark: BenchmarkConfig = Field(default_factory=BenchmarkConfig)
    adversarial: AdversarialConfig = Field(default_factory=AdversarialConfig)
    tls: TlsConfig = Field(default_factory=TlsConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    migration: MigrationConfig = Field(default_factory=MigrationConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)

    @field_validator("schema_version")
    @classmethod
    def _supported_schema(cls, value: int) -> int:
        if value != SCHEMA_VERSION:
            raise ValueError(
                f"unsupported configuration schema_version {value}; expected {SCHEMA_VERSION}"
            )
        return value


def _candidate_paths(explicit: Path | None) -> list[Path]:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
        return candidates
    env_path = os.environ.get(CONFIG_ENV_VAR)
    if env_path:
        candidates.append(Path(env_path).expanduser())
    candidates.append(Path.cwd() / CONFIG_FILENAME)
    candidates.append(Path.cwd() / f".{CONFIG_FILENAME}")
    candidates.append(default_config_dir() / "config.toml")
    return candidates


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(explicit: Path | None = None) -> ForgeConfig:
    """Load and validate configuration.

    Raises
    ------
    ConfigError
        If a configuration file exists but cannot be parsed or validated.
    """
    selected: Path | None = None
    raw: dict[str, Any] = {}
    for candidate in _candidate_paths(explicit):
        if candidate.exists():
            if not candidate.is_file():
                raise ConfigError(f"configuration path is not a file: {candidate}")
            selected = candidate
            try:
                with candidate.open("rb") as handle:
                    raw = tomllib.load(handle)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"cannot read configuration {candidate}: {exc}") from exc
            break

    if explicit is not None and selected is None:
        raise ConfigError(f"configuration file not found: {explicit}")

    try:
        config = ForgeConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc, selected)) from exc
    return config


def _format_validation_error(exc: ValidationError, source: Path | None) -> str:
    origin = f" in {source}" if source else ""
    lines = [f"invalid configuration{origin}:"]
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        lines.append(f"  - {location}: {error['msg']}")
    return "\n".join(lines)


def config_to_toml(config: ForgeConfig) -> str:
    """Serialize a configuration object to TOML without external dependencies.

    The serializer intentionally supports only the scalar and list shapes used
    by :class:`ForgeConfig`. Paths are written as strings.
    """
    lines: list[str] = [
        "# PQC-Forge configuration",
        "# Unknown keys are rejected. See docs/installation.md.",
        f"schema_version = {config.schema_version}",
        "",
    ]
    for section_name in (
        "general",
        "scan",
        "providers",
        "lab",
        "interop",
        "benchmark",
        "adversarial",
        "tls",
        "reporting",
        "migration",
        "storage",
    ):
        section = getattr(config, section_name)
        lines.append(f"[{section_name}]")
        data = section.model_dump(mode="python")
        for key, value in data.items():
            if value is None:
                continue
            lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, Path):
        return _toml_string(str(value))
    if value is None:
        return '""'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return _toml_string(str(value))


def _toml_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def write_default_config(path: Path, *, force: bool = False) -> Path:
    """Write a fully commented default configuration file."""
    target = path.expanduser()
    if target.exists() and not force:
        raise ConfigError(f"refusing to overwrite existing file: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(config_to_toml(ForgeConfig()), encoding="utf-8")
    return target


def merge_overrides(config: ForgeConfig, overrides: dict[str, Any]) -> ForgeConfig:
    """Apply a nested dictionary of overrides, validating the result."""
    data = _deep_merge(config.model_dump(mode="python"), overrides)
    try:
        return ForgeConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc, None)) from exc
