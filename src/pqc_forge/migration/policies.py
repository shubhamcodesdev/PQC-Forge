"""Organizational migration policies with strict validation."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..errors import ConfigError

POLICY_SCHEMA_VERSION = 1


class MigrationPolicy(BaseModel):
    """Configurable migration policy.

    Policies are evidence filters and organizational requirements. They do not
    turn heuristic inventory results into proof of exploitability.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    schema_version: int = POLICY_SCHEMA_VERSION
    name: str = "default"
    description: str = "Default PQC-Forge migration policy"
    forbidden_algorithms: list[str] = Field(default_factory=list)
    required_algorithms: list[str] = Field(default_factory=list)
    require_pqc_for_public_key: bool = False
    minimum_confidence: float = Field(default=0.35, ge=0.0, le=1.0)
    ignore_contexts: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Literal["critical", "high", "medium", "low", "info"]] = Field(
        default_factory=dict
    )
    priority_overrides: dict[str, Literal["P0", "P1", "P2", "P3"]] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _schema(cls, value: int) -> int:
        if value != POLICY_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported policy schema_version {value}; expected {POLICY_SCHEMA_VERSION}"
            )
        return value

    @field_validator("forbidden_algorithms", "required_algorithms")
    @classmethod
    def _normalize_algorithms(cls, values: list[str]) -> list[str]:
        return sorted({value.strip().lower() for value in values if value.strip()})


def load_policy(path: Path | None) -> MigrationPolicy:
    """Load a TOML or YAML policy file, or return the default policy."""
    if path is None:
        return MigrationPolicy()
    target = path.expanduser()
    if not target.is_file():
        raise ConfigError(f"migration policy file not found: {target}")
    try:
        if target.suffix.lower() == ".toml":
            with target.open("rb") as handle:
                raw = tomllib.load(handle)
        elif target.suffix.lower() in {".yaml", ".yml"}:
            raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        else:
            raise ConfigError("migration policy must be .toml, .yaml, or .yml")
        if not isinstance(raw, dict):
            raise ConfigError("migration policy must be a mapping")
        return MigrationPolicy.model_validate(raw)
    except (OSError, tomllib.TOMLDecodeError, yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"invalid migration policy {target}: {exc}") from exc


def policy_summary(policy: MigrationPolicy) -> dict[str, object]:
    return policy.model_dump(mode="json")
