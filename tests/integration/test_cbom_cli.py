"""Integration tests for the CBOM CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pqc_forge.cli import app
from pqc_forge.errors import ExitCode

runner = CliRunner()


def test_cbom_export_and_validate_cli(tmp_path: Path) -> None:
    sample_bank = tmp_path / "bank_app"
    sample_bank.mkdir()
    (sample_bank / "payment_service.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, mlkem\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )

    cbom_out = tmp_path / "bank-cbom.json"
    export_res = runner.invoke(
        app,
        ["cbom", "export", str(sample_bank), "--output", str(cbom_out), "--no-save"],
    )
    assert export_res.exit_code == 0, export_res.output
    assert cbom_out.is_file()

    payload = json.loads(cbom_out.read_text(encoding="utf-8"))
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["specVersion"] == "1.6"

    val_res = runner.invoke(app, ["cbom", "validate", str(cbom_out), "--json"])
    assert val_res.exit_code == 0, val_res.output
    val_json = json.loads(val_res.output)
    assert val_json["valid"] is True
    assert val_json["cryptographic_asset_count"] >= 1


def test_cbom_validate_rejects_invalid_file(tmp_path: Path) -> None:
    bad_file = tmp_path / "invalid-cbom.json"
    bad_file.write_text('{"bomFormat": "SPDX", "specVersion": "2.3"}', encoding="utf-8")

    res = runner.invoke(app, ["cbom", "validate", str(bad_file)])
    assert res.exit_code == int(ExitCode.VALIDATION_FAILED)


def test_cbom_export_from_inventory_report(tmp_path: Path) -> None:
    report_path = tmp_path / "inventory.json"
    scan_res = runner.invoke(
        app,
        [
            "scan",
            "examples/sample-project",
            "--format",
            "json",
            "--output",
            str(report_path),
            "--no-save",
        ],
    )
    assert scan_res.exit_code == 0, scan_res.output

    cbom_res = runner.invoke(
        app,
        ["cbom", "export", str(report_path), "--from-report"],
    )
    assert cbom_res.exit_code == 0, cbom_res.output
    cbom_payload = json.loads(cbom_res.output)
    assert cbom_payload["specVersion"] == "1.6"
    assert len(cbom_payload["components"]) >= 1


def test_cbom_export_from_migration_report_and_path_escape(tmp_path: Path) -> None:
    mig_path = tmp_path / "migration.json"
    mig_res = runner.invoke(
        app,
        [
            "migrate",
            "assess",
            "examples/sample-project",
            "--format",
            "json",
            "--output",
            str(mig_path),
            "--no-save",
        ],
    )
    assert mig_res.exit_code == 0, mig_res.output

    cbom_res = runner.invoke(app, ["cbom", "export", str(mig_path), "--from-report"])
    assert cbom_res.exit_code == 0, cbom_res.output
    cbom_payload = json.loads(cbom_res.output)
    assert cbom_payload["specVersion"] == "1.6"
    assert len(cbom_payload["components"]) >= 1

    # Relative path escape is refused with SECURITY_REFUSED
    escape_res = runner.invoke(
        app,
        ["cbom", "export", str(mig_path), "--from-report", "--output", "../../escape-cbom.json"],
    )
    assert escape_res.exit_code == int(ExitCode.SECURITY_REFUSED)
