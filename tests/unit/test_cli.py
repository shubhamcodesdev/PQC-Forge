"""CLI behavior and stable exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqc_forge.cli import app

runner = CliRunner()


def _text(result: object) -> str:
    output = getattr(result, "output", "") or ""
    stderr = getattr(result, "stderr", "") or ""
    return f"{output}{stderr}"


@pytest.fixture
def env(config_file: Path) -> dict[str, str]:
    return {"PQC_FORGE_CONFIG": str(config_file)}


def test_version_command(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["version"], env=env)
    assert result.exit_code == 0
    assert "pqc-forge" in result.output


def test_version_flag(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["--version"], env=env)
    assert result.exit_code == 0
    assert "pqc-forge" in result.output


def test_help(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["--help"], env=env)
    assert result.exit_code == 0
    assert "inventory" in result.output


def test_doctor(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["doctor", "--json"], env=env)
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["status"] in {"ok", "warn"}
    assert payload["checks"]


def test_scan_json(env: dict[str, str], sample_project: Path) -> None:
    result = runner.invoke(
        app,
        ["scan", str(sample_project), "--format", "json", "--no-save"],
        env=env,
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["report_type"] == "inventory"
    assert payload["summary"]["files_scanned"] >= 1


def test_scan_gate_failure(env: dict[str, str], sample_project: Path) -> None:
    result = runner.invoke(
        app,
        ["scan", str(sample_project), "--fail-on", "high", "--no-save"],
        env=env,
    )
    assert result.exit_code == 1
    assert "gate failed" in _text(result)


def test_scan_invalid_format(env: dict[str, str], sample_project: Path) -> None:
    result = runner.invoke(
        app,
        ["scan", str(sample_project), "--format", "xml", "--no-save"],
        env=env,
    )
    assert result.exit_code == 3
    assert "not supported" in _text(result)


def test_lab_kat(env: dict[str, str]) -> None:
    result = runner.invoke(
        app,
        ["lab", "kat", "-a", "ml-kem", "--format", "json", "--no-save"],
        env=env,
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["summary"]["failed"] == 0
    assert payload["summary"]["passed"] > 0


def test_lab_kat_unknown_provider(env: dict[str, str]) -> None:
    result = runner.invoke(
        app,
        ["lab", "kat", "-a", "ml-kem", "--provider", "missing", "--no-save"],
        env=env,
    )
    assert result.exit_code == 3
    assert "unknown provider" in _text(result)


def test_report_schema(env: dict[str, str], tmp_path: Path) -> None:
    destination = tmp_path / "schemas"
    result = runner.invoke(app, ["report", "schema", "--output", str(destination)], env=env)
    assert result.exit_code == 0
    assert (destination / "inventory-1.0.schema.json").exists()


def test_vectors_list_json(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["vectors", "list", "--json"], env=env)
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert len(payload) >= 6
    assert all(item["provenance"]["source"] for item in payload)


def test_config_show(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["config", "show"], env=env)
    assert result.exit_code == 0
    assert "[general]" in result.output
    assert "schema_version" in result.output


def test_config_init(env: dict[str, str], tmp_path: Path) -> None:
    target = tmp_path / "new.toml"
    result = runner.invoke(app, ["config", "init", str(target)], env=env)
    assert result.exit_code == 0
    assert target.exists()


def test_tls_external_requires_authorization(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["tls", "inspect", "example.com", "--no-save"], env=env)
    assert result.exit_code == 5
    assert "authorization" in _text(result)


def test_results_storage_disabled(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["results", "list"], env=env)
    assert result.exit_code == 1
    assert "disabled" in _text(result)


def test_benchmark_csv(env: dict[str, str]) -> None:
    result = runner.invoke(
        app,
        ["benchmark", "run", "-a", "ml-kem", "-p", "ML-KEM-768", "--format", "csv", "--no-save"],
        env=env,
    )
    assert result.exit_code == 0
    assert result.output.startswith("algorithm,parameter_set,provider,operation")
