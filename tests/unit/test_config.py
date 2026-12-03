"""Configuration loading, validation, and serialization."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from pqc_forge.config import (
    ForgeConfig,
    config_to_toml,
    load_config,
    merge_overrides,
    write_default_config,
)
from pqc_forge.errors import ConfigError


def test_defaults_are_stable() -> None:
    config = ForgeConfig()
    assert config.schema_version == 1
    assert config.scan.follow_symlinks is False
    assert config.scan.include_hidden is False
    assert config.tls.require_authorization is True
    assert config.tls.allow_external is False
    assert config.reporting.redact_secrets is True
    assert config.general.max_workers >= 1


def test_toml_round_trip(tmp_path: Path) -> None:
    config = merge_overrides(
        ForgeConfig(),
        {"general": {"output_dir": str(tmp_path / "out"), "log_level": "DEBUG"}},
    )
    text = config_to_toml(config)
    data = tomllib.loads(text)
    assert data["schema_version"] == 1
    assert data["general"]["log_level"] == "DEBUG"
    assert data["general"]["output_dir"] == str(tmp_path / "out")
    reloaded = ForgeConfig.model_validate(data)
    assert reloaded.general.log_level == "DEBUG"


def test_unknown_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text("[general]\nmade_up_option = true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="made_up_option"):
        load_config(path)


def test_unknown_schema_version_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text("schema_version = 99\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="schema_version"):
        load_config(path)


def test_explicit_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")


def test_merge_overrides_validates_result() -> None:
    with pytest.raises(ConfigError, match="tls"):
        merge_overrides(ForgeConfig(), {"tls": {"timeout_seconds": -1}})


def test_write_default_config_refuses_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    write_default_config(path)
    with pytest.raises(ConfigError, match="overwrite"):
        write_default_config(path)
    write_default_config(path, force=True)


def test_load_config_from_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "env.toml"
    path.write_text('[general]\nlog_level = "ERROR"\n', encoding="utf-8")
    monkeypatch.setenv("PQC_FORGE_CONFIG", str(path))
    assert load_config().general.log_level == "ERROR"


def test_config_serialization_omits_none() -> None:
    config = ForgeConfig()
    text = config_to_toml(config)
    assert "policy_file" not in text
    assert "openssl_path" not in text
