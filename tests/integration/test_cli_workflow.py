"""A complete CLI workflow: scan, migrate, render, validate."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pqc_forge.cli import app

runner = CliRunner()


def test_cli_scan_render_validate(config_file: Path, sample_project: Path, tmp_path: Path) -> None:
    env = {"PQC_FORGE_CONFIG": str(config_file)}
    scan_path = tmp_path / "scan.json"
    result = runner.invoke(
        app,
        ["scan", str(sample_project), "--output", str(scan_path), "--no-save"],
        env=env,
    )
    assert result.exit_code == 0
    assert scan_path.exists()

    html_path = tmp_path / "scan.html"
    result = runner.invoke(
        app,
        ["report", "render", str(scan_path), "--format", "html", "--output", str(html_path)],
        env=env,
    )
    assert result.exit_code == 0
    assert html_path.exists()
    assert "<html" in html_path.read_text(encoding="utf-8")

    result = runner.invoke(app, ["report", "validate", str(scan_path)], env=env)
    assert result.exit_code == 0
    assert "valid inventory report" in result.output


def test_cli_migrate_gate(config_file: Path, vulnerable_project: Path, tmp_path: Path) -> None:
    env = {"PQC_FORGE_CONFIG": str(config_file)}
    result = runner.invoke(
        app,
        [
            "migrate",
            "assess",
            str(vulnerable_project),
            "--format",
            "json",
            "--output",
            str(tmp_path / "migration.json"),
            "--fail-on",
            "high",
            "--no-save",
        ],
        env=env,
    )
    assert result.exit_code == 1
    payload = json.loads((tmp_path / "migration.json").read_text(encoding="utf-8"))
    assert payload["report_type"] == "migration"
    assert payload["findings"]
