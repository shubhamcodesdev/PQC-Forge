"""Report rendering, schema validation, and safe file output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqc_forge.benchmark import benchmark_algorithm
from pqc_forge.config import ForgeConfig
from pqc_forge.errors import ReportError
from pqc_forge.inventory import scan_project
from pqc_forge.migration import assess_project
from pqc_forge.models import SCHEMA_VERSION, InteropCell, InteropReport, TestStatus
from pqc_forge.providers import Provider
from pqc_forge.reporting import (
    default_filename,
    format_report,
    render_csv,
    render_html,
    render_json,
    render_sarif,
    report_to_dict,
    supported_formats,
    validate_report,
    write_report,
    write_schemas,
)


def test_json_round_trip(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    payload = json.loads(render_json(report))
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["report_type"] == "inventory"
    assert payload["summary"]["files_scanned"] >= 1
    validated = validate_report(payload, "inventory")
    assert validated.report_type == "inventory"


def test_html_escapes_and_contains_summary(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    html = render_html(report)
    assert "<!DOCTYPE html>" in html
    assert "PQC-Forge Report" in html
    assert "Limitations" in html
    assert "<script" not in html.lower()


def test_sarif_structure(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "pqc-forge"
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"]
    assert all("ruleId" in result for result in run["results"])


def test_migration_sarif(sample_project: Path, config: ForgeConfig) -> None:
    report = assess_project(sample_project, config)
    sarif = json.loads(render_sarif(report))
    assert sarif["runs"][0]["results"]


def test_csv_headers(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    csv_text = render_csv(report)
    assert csv_text.startswith("id,file,line,column,rule_id,algorithm")
    assert csv_text.endswith("\n")


def test_benchmark_csv(provider: Provider, config: ForgeConfig) -> None:
    report = benchmark_algorithm(provider, "ml-kem", ["ML-KEM-768"], config)
    csv_text = render_csv(report)
    assert "median_ms" in csv_text.splitlines()[0]
    assert "encapsulate" in csv_text


def test_unsupported_format_raises(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    with pytest.raises(ReportError):
        format_report(report, "xml")
    with pytest.raises(ReportError):
        format_report(report, "pdf")


def test_validate_report_rejects_bad_payload() -> None:
    with pytest.raises(ReportError):
        validate_report({"report_type": "inventory"}, "inventory")
    with pytest.raises(ReportError):
        validate_report({}, "unknown")


def test_write_report(tmp_path: Path, sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    target = write_report(report, "json", tmp_path / "report.json")
    assert target.exists()
    assert json.loads(target.read_text(encoding="utf-8"))["report_type"] == "inventory"


def test_write_report_refuses_symlink(
    tmp_path: Path, sample_project: Path, config: ForgeConfig
) -> None:
    report = scan_project(sample_project, config)
    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    with pytest.raises(ReportError, match="symlink"):
        write_report(report, "json", link)


def test_write_report_refuses_dangling_symlink(
    tmp_path: Path, sample_project: Path, config: ForgeConfig
) -> None:
    report = scan_project(sample_project, config)
    link = tmp_path / "dangling.json"
    try:
        link.symlink_to(tmp_path / "does-not-exist.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    with pytest.raises(ReportError, match="symlink"):
        write_report(report, "json", link)


def test_csv_neutralizes_formula_injection() -> None:
    report = InteropReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-01-01T00:00:00Z",
        platform={},
        providers=["cryptography"],
        cells=[
            InteropCell(
                algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                operation="kem",
                producer="cryptography",
                consumer="cryptography",
                status=TestStatus.PASSED,
                detail='=HYPERLINK("http://example.invalid")',
            )
        ],
    )
    rendered = render_csv(report)
    assert "'=HYPERLINK" in rendered
    assert "\n=HYPERLINK" not in rendered


def test_write_schemas(tmp_path: Path) -> None:
    written = write_schemas(tmp_path / "schemas")
    assert len(written) >= 8
    for path in written:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "properties" in data


def test_default_filename(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    name = default_filename(report, "json")
    assert name.startswith("pqc-forge-inventory-")
    assert name.endswith(".json")


def test_supported_formats(sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    formats = supported_formats(report)
    assert {"terminal", "json", "html", "sarif", "csv"} <= set(formats)


def test_report_to_dict_rejects_unknown() -> None:
    with pytest.raises(ReportError):
        report_to_dict(object())
