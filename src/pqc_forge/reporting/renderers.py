"""Report renderers for terminal, JSON, HTML, SARIF, and CSV."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.markup import escape as escape_markup
from rich.panel import Panel
from rich.table import Table

from ..errors import ReportError
from ..models import (
    BenchmarkReport,
    FunctionalReport,
    FuzzReport,
    InteropReport,
    KatReport,
    MigrationReport,
    ScanReport,
    TlsReport,
)
from .schemas import REPORT_MODELS

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _display(value: object) -> str:
    """Escape untrusted text for Rich markup and strip control characters."""
    return escape_markup(_CONTROL_CHARS.sub("", str(value)))


def report_to_dict(report: Any) -> dict[str, Any]:
    """Convert a Pydantic report into JSON-compatible data."""
    model_dump = getattr(report, "model_dump", None)
    if callable(model_dump):
        payload: dict[str, Any] = model_dump(mode="json")
        return payload
    raise ReportError(f"unsupported report object: {type(report).__name__}")


def render_json(report: Any) -> str:
    return json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"


def render_html(report: Any) -> str:
    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template("report.html.j2")
    return template.render(data=report_to_dict(report))


def _sarif_level(level: str) -> str:
    normalized = level.lower()
    if normalized in {"critical", "high", "vulnerable-shor"}:
        return "error"
    if normalized in {"medium", "weakened-grover"}:
        return "warning"
    return "note"


def render_sarif(report: Any) -> str:
    """Render an inventory or migration report as SARIF 2.1.0."""
    data = report_to_dict(report)
    if isinstance(report, ScanReport):
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for finding in report.findings:
            if finding.suppressed:
                continue
            rules.setdefault(
                finding.rule_id,
                {
                    "id": finding.rule_id,
                    "name": finding.rule_id,
                    "shortDescription": {"text": f"{finding.algorithm} reference"},
                    "properties": {
                        "algorithm": finding.algorithm,
                        "family": finding.family.value,
                        "quantumRisk": finding.quantum_risk.value,
                    },
                },
            )
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _sarif_level(finding.quantum_risk.value),
                    "message": {
                        "text": (
                            f"{finding.algorithm} reference ({finding.family.value}, "
                            f"confidence {finding.confidence:.2f})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file},
                                **(
                                    {
                                        "region": {
                                            "startLine": finding.line,
                                            "startColumn": max(1, finding.column),
                                        }
                                    }
                                    if finding.line >= 1
                                    else {}
                                ),
                            }
                        }
                    ],
                    "partialFingerprints": {"pqcForgeFinding/v1": finding.id},
                    "properties": {
                        "algorithmClass": finding.algorithm_class.value,
                        "context": finding.context.value,
                        "language": finding.language,
                        "confidence": finding.confidence,
                        "evidence": finding.evidence,
                    },
                }
            )
        execution_successful = not report.errors
        working_directory = report.target
    elif isinstance(report, MigrationReport):
        rules = {}
        results = []
        for migration_finding in report.findings:
            rules.setdefault(
                migration_finding.id,
                {
                    "id": migration_finding.id,
                    "name": migration_finding.id,
                    "shortDescription": {"text": migration_finding.title},
                    "properties": {"category": migration_finding.category},
                },
            )
            results.append(
                {
                    "ruleId": migration_finding.id,
                    "level": _sarif_level(migration_finding.severity.value),
                    "message": {"text": migration_finding.title},
                    "properties": {
                        "category": migration_finding.category,
                        "severity": migration_finding.severity.value,
                        "priority": migration_finding.priority.value,
                        "confidence": migration_finding.confidence.value,
                        "recommendation": migration_finding.recommendation,
                        "evidenceRefs": migration_finding.evidence_refs,
                    },
                }
            )
        execution_successful = not report.errors
        working_directory = report.target
    else:
        raise ReportError("SARIF output is supported for inventory and migration reports")
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqc-forge",
                        "version": data.get("tool", {}).get("version", ""),
                        "informationUri": "https://github.com/shubhamcodesdev/PQC-Forge",
                        "rules": sorted(rules.values(), key=lambda rule: rule["id"]),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": execution_successful,
                        "endTimeUtc": report.timestamp,
                        "workingDirectory": {"uri": working_directory},
                    }
                ],
                "results": results,
                "properties": {
                    "reportType": data.get("report_type"),
                    "schemaVersion": data.get("schema_version"),
                    "limitations": report.limitations,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _csv_safe(value: object) -> object:
    """Neutralize spreadsheet formula injection in string cells.

    Inventory evidence and paths come from untrusted repositories. A cell that
    begins with ``=``, ``+``, ``-``, ``@``, tab, or carriage return can be
    interpreted as a formula by spreadsheet applications. Prefixing with a
    single quote keeps the value literal without dropping evidence.
    """
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


class _CsvWriter:
    """CSV writer wrapper that sanitizes every emitted cell."""

    def __init__(self, writer: Any) -> None:
        self._writer = writer

    def writerow(self, row: Any) -> None:
        self._writer.writerow([_csv_safe(value) for value in row])


def render_csv(report: Any) -> str:
    """Render tabular report data as RFC 4180-style CSV with ``\\n`` endings."""
    output = io.StringIO()
    writer = _CsvWriter(csv.writer(output, lineterminator="\n"))
    if isinstance(report, BenchmarkReport):
        writer.writerow(
            [
                "algorithm",
                "parameter_set",
                "provider",
                "operation",
                "count",
                "min_ms",
                "max_ms",
                "mean_ms",
                "median_ms",
                "stdev_ms",
                "p90_ms",
                "p95_ms",
                "p99_ms",
                "outliers_excluded",
                "public_key_bytes",
                "private_key_bytes",
                "ciphertext_bytes",
                "signature_bytes",
                "peak_memory_bytes",
                "notes",
            ]
        )
        for result in report.results:
            writer.writerow(
                [
                    result.algorithm,
                    result.parameter_set,
                    result.provider,
                    result.operation,
                    result.stats.count,
                    f"{result.stats.min:.6f}",
                    f"{result.stats.max:.6f}",
                    f"{result.stats.mean:.6f}",
                    f"{result.stats.median:.6f}",
                    f"{result.stats.stdev:.6f}",
                    f"{result.stats.p90:.6f}",
                    f"{result.stats.p95:.6f}",
                    f"{result.stats.p99:.6f}",
                    result.stats.outliers_excluded,
                    result.key_sizes.get("public_key", ""),
                    result.key_sizes.get("private_key", ""),
                    result.key_sizes.get("ciphertext", ""),
                    result.key_sizes.get("signature", ""),
                    result.peak_memory_bytes or "",
                    result.notes or "",
                ]
            )
        return output.getvalue()
    if isinstance(report, ScanReport):
        writer.writerow(
            [
                "id",
                "file",
                "line",
                "column",
                "rule_id",
                "algorithm",
                "family",
                "class",
                "quantum_risk",
                "context",
                "language",
                "confidence",
                "suppressed",
                "evidence",
            ]
        )
        for finding in report.findings:
            writer.writerow(
                [
                    finding.id,
                    finding.file,
                    finding.line,
                    finding.column,
                    finding.rule_id,
                    finding.algorithm,
                    finding.family.value,
                    finding.algorithm_class.value,
                    finding.quantum_risk.value,
                    finding.context.value,
                    finding.language,
                    f"{finding.confidence:.2f}",
                    finding.suppressed,
                    finding.evidence,
                ]
            )
        return output.getvalue()
    if isinstance(report, MigrationReport):
        writer.writerow(
            [
                "id",
                "title",
                "category",
                "severity",
                "priority",
                "confidence",
                "evidence_refs",
                "recommendation",
            ]
        )
        for migration_finding in report.findings:
            writer.writerow(
                [
                    migration_finding.id,
                    migration_finding.title,
                    migration_finding.category,
                    migration_finding.severity.value,
                    migration_finding.priority.value,
                    migration_finding.confidence.value,
                    ";".join(migration_finding.evidence_refs),
                    migration_finding.recommendation,
                ]
            )
        return output.getvalue()
    if isinstance(report, InteropReport):
        writer.writerow(
            [
                "algorithm",
                "parameter_set",
                "operation",
                "producer",
                "consumer",
                "status",
                "independence",
                "duration_ms",
                "detail",
                "independence_detail",
            ]
        )
        for cell in report.cells:
            writer.writerow(
                [
                    cell.algorithm,
                    cell.parameter_set,
                    cell.operation,
                    cell.producer,
                    cell.consumer,
                    cell.status.value,
                    cell.independence.value,
                    f"{cell.duration_ms:.6f}",
                    cell.detail,
                    cell.independence_detail,
                ]
            )
        return output.getvalue()
    raise ReportError(
        "CSV output is supported for inventory, benchmark, migration, and interop reports"
    )


def _summary_table(title: str, summary: dict[str, Any]) -> Table:
    table = Table(title=title, show_header=True, header_style="bold")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    for key, value in summary.items():
        if isinstance(value, dict):
            for subkey, subvalue in value.items():
                table.add_row(f"{key}.{subkey}", str(subvalue))
        else:
            table.add_row(key, str(value))
    return table


def render_terminal(report: Any, console: Console | None = None) -> None:
    """Print a human-readable report. Secrets are never present in reports."""
    active = console or Console()
    if isinstance(report, ScanReport):
        active.print(
            Panel(
                f"[bold]{report.summary.findings_active}[/bold] active findings across "
                f"[bold]{report.summary.files_scanned}[/bold] files\n"
                f"PQC references: {report.summary.pqc_references}  "
                f"Classical references: {report.summary.classical_references}  "
                f"Hybrid: {report.summary.hybrid_references}",
                title="Cryptographic inventory",
                border_style="cyan",
            )
        )
        table = Table(show_header=True, header_style="bold")
        table.add_column("Location", style="cyan", no_wrap=True, max_width=52, overflow="ellipsis")
        table.add_column("Algorithm", max_width=24, overflow="ellipsis")
        table.add_column("Risk", max_width=20, overflow="ellipsis")
        table.add_column("Confidence", justify="right")
        table.add_column("Evidence", overflow="ellipsis", max_width=72)
        risk_rank = {"vulnerable-shor": 0, "unknown": 1, "weakened-grover": 2, "pqc": 3}
        active_findings = [finding for finding in report.findings if not finding.suppressed]
        active_findings.sort(
            key=lambda finding: (
                risk_rank.get(finding.quantum_risk.value, 9),
                -finding.confidence,
                finding.file,
                finding.line,
            )
        )
        for finding in active_findings[:100]:
            table.add_row(
                _display(f"{finding.file}:{finding.line}"),
                _display(finding.algorithm),
                finding.quantum_risk.value,
                f"{finding.confidence:.2f}",
                _display(finding.evidence),
            )
        if active_findings:
            active.print(table)
        if len(active_findings) > 100:
            active.print(
                f"[dim]... {len(active_findings) - 100} more findings; use --format json or csv "
                "for the complete set[/dim]"
            )
        active.print(_summary_table("Summary", report.summary.model_dump(mode="json")))
    elif isinstance(report, (KatReport, FunctionalReport)):
        active.print(
            Panel(
                f"provider=[bold]{report.provider}[/bold]  algorithm=[bold]{report.algorithm}[/bold]\n"
                f"passed={report.summary.passed} failed={report.summary.failed} "
                f"skipped={report.summary.skipped} unsupported={report.summary.unsupported} "
                f"errors={report.summary.errors}",
                title="Test summary",
                border_style="green" if report.summary.failed == 0 else "red",
            )
        )
        table = Table(show_header=True, header_style="bold")
        table.add_column("Test", overflow="fold")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for result in report.results:
            table.add_row(_display(result.name), result.status.value, _display(result.message))
        active.print(table)
    elif isinstance(report, InteropReport):
        active.print(
            Panel(
                f"providers={', '.join(report.providers) or 'none'}  "
                f"passed={report.summary.passed} failed={report.summary.failed} "
                f"unsupported={report.summary.unsupported} errors={report.summary.errors}\n"
                f"independence={report.independence.get('claim', 'unknown')}  "
                f"independent-passed={report.summary.independent_passed}  "
                f"shared-backend-passed={report.summary.shared_backend_passed}",
                title="Interoperability matrix",
                border_style="cyan",
            )
        )
        table = Table(show_header=True, header_style="bold")
        table.add_column("Parameter set")
        table.add_column("Operation")
        table.add_column("Producer")
        table.add_column("Consumer")
        table.add_column("Independence")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for cell in report.cells:
            table.add_row(
                cell.parameter_set,
                cell.operation,
                cell.producer,
                cell.consumer,
                cell.independence.value,
                cell.status.value,
                _display(cell.detail),
            )
        active.print(table)
    elif isinstance(report, BenchmarkReport):
        table = Table(title="Benchmark results", show_header=True, header_style="bold")
        table.add_column("Algorithm")
        table.add_column("Parameter set")
        table.add_column("Operation")
        table.add_column("Median ms", justify="right")
        table.add_column("p95 ms", justify="right")
        table.add_column("n", justify="right")
        table.add_column("Sizes", overflow="fold")
        for benchmark_result in report.results:
            table.add_row(
                benchmark_result.algorithm,
                benchmark_result.parameter_set,
                benchmark_result.operation,
                f"{benchmark_result.stats.median:.4f}",
                f"{benchmark_result.stats.p95:.4f}",
                str(benchmark_result.stats.count),
                ", ".join(f"{key}={value}" for key, value in benchmark_result.key_sizes.items()),
            )
        active.print(table)
        active.print(
            f"[dim]Environment: {report.environment.get('os')} "
            f"{report.environment.get('os_release')} / {report.environment.get('processor')} / "
            f"Python {report.environment.get('python_version')}[/dim]"
        )
    elif isinstance(report, FuzzReport):
        active.print(
            Panel(
                f"engine={report.engine}  iterations={report.iterations}  "
                f"timeouts={report.timeouts}  crashes={report.crashes}\n"
                f"findings={len(report.findings)}",
                title="Adversarial testing",
                border_style="red" if report.findings else "green",
            )
        )
        for message in report.findings:
            active.print(f"[red]-[/red] {_display(message)}")
        table = Table(show_header=True, header_style="bold")
        table.add_column("Case", overflow="fold")
        table.add_column("Outcome")
        table.add_column("Accepted")
        table.add_column("Detail", overflow="fold")
        for case in report.cases[:50]:
            table.add_row(
                _display(case.name), case.outcome, str(case.accepted), _display(case.message)
            )
        active.print(table)
        if len(report.cases) > 50:
            active.print(
                f"[dim]... {len(report.cases) - 50} more cases; use JSON for the full set[/dim]"
            )
    elif isinstance(report, TlsReport):
        active.print(
            Panel(
                f"target=[bold]{report.target}:{report.port}[/bold]  connected={report.connected}\n"
                f"TLS={report.tls_version}  cipher={report.cipher_suite}\n"
                f"group={report.key_exchange_group}  hybrid={report.hybrid_negotiated}  "
                f"pqc={report.pqc_negotiated}  classical-fallback={report.classical_fallback}",
                title="TLS inspection",
                border_style="cyan" if report.connected else "red",
            )
        )
        if report.certificate:
            active.print(
                Panel(
                    f"subject: {_display(report.certificate.subject)}\n"
                    f"issuer: {_display(report.certificate.issuer)}\n"
                    f"valid: {report.certificate.not_before} .. {report.certificate.not_after}\n"
                    f"public key: {_display(report.certificate.public_key_algorithm)}\n"
                    f"signature: {_display(report.certificate.signature_algorithm)}\n"
                    f"SHA-256: {report.certificate.sha256_fingerprint}",
                    title="Leaf certificate",
                )
            )
    elif isinstance(report, MigrationReport):
        active.print(
            Panel(
                f"readiness=[bold]{report.readiness.get('level')}[/bold]\n"
                f"{report.readiness.get('rationale')}",
                title="Migration assessment",
                border_style="cyan",
            )
        )
        table = Table(show_header=True, header_style="bold")
        table.add_column("Priority")
        table.add_column("Severity")
        table.add_column("Title", overflow="fold")
        table.add_column("Confidence")
        table.add_column("Evidence refs", overflow="fold")
        for migration_finding in report.findings:
            table.add_row(
                migration_finding.priority.value,
                migration_finding.severity.value,
                migration_finding.title,
                migration_finding.confidence.value,
                ", ".join(migration_finding.evidence_refs),
            )
        active.print(table)
    else:
        active.print_json(json.dumps(report_to_dict(report)))
    if getattr(report, "limitations", None):
        active.print("[bold]Limitations[/bold]")
        for limitation in report.limitations:
            active.print(f"  - {_display(limitation)}")
    if getattr(report, "errors", None):
        active.print("[bold red]Errors[/bold red]")
        for error in report.errors:
            active.print(f"  - {_display(error)}")


def format_report(report: Any, output_format: str) -> str | None:
    """Return rendered report text, or ``None`` for terminal output."""
    if output_format == "json":
        return render_json(report)
    if output_format == "html":
        return render_html(report)
    if output_format == "sarif":
        return render_sarif(report)
    if output_format == "csv":
        return render_csv(report)
    if output_format == "terminal":
        return None
    raise ReportError(f"unsupported report format: {output_format}")


def write_report(report: Any, output_format: str, output: Path) -> Path:
    """Write a rendered report to a regular file, refusing symlink targets."""
    rendered = format_report(report, output_format)
    if rendered is None:
        raise ReportError("terminal format cannot be written to a file")
    target = output.expanduser()
    if target.is_symlink():
        raise ReportError(f"refusing to write through symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    return target


def default_filename(report: Any, output_format: str) -> str:
    """Return a deterministic default report filename."""
    report_type = report_to_dict(report).get("report_type", "report")
    timestamp = (
        str(report_to_dict(report).get("timestamp", "latest")).replace(":", "").replace("-", "")
    )
    extension = {"json": "json", "html": "html", "sarif": "sarif", "csv": "csv"}.get(
        output_format, output_format
    )
    return f"pqc-forge-{report_type}-{timestamp}.{extension}"


def supported_formats(report: Any) -> list[str]:
    """Return formats supported for a specific report type."""
    formats = ["terminal", "json", "html"]
    if isinstance(report, (ScanReport, MigrationReport)):
        formats.extend(["sarif", "csv"])
    if isinstance(report, (BenchmarkReport, InteropReport)):
        formats.append("csv")
    return formats


def report_model_for(report_type: str) -> type | None:
    return REPORT_MODELS.get(report_type)
