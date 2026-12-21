"""PQC-Forge command-line interface.

The CLI is intentionally thin: every command delegates to a tested subsystem
and renders a typed report. Exit codes are stable and documented in
``docs/cli-reference.md``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .cbom import (
    build_cbom,
    cbom_from_report_dict,
    render_cbom_json,
    validate_cbom,
    validate_cbom_or_raise,
)
from .config import config_to_toml, load_config, write_default_config
from .core import (
    create_context,
    evaluate_migration_gate,
    evaluate_scan_gate,
    run_benchmark_lab,
    run_doctor,
    run_fuzz_lab,
    run_interop_matrix,
    run_migration_assessment,
    run_scan,
    run_tests,
    run_tls_inspection,
)
from .core.context import AppContext
from .errors import ExitCode, ForgeError, ValidationError
from .lab import import_acvp_vectors, load_vector_directory, write_vector_file
from .models import VectorProvenance
from .reporting import (
    default_filename,
    format_report,
    render_terminal,
    supported_formats,
    validate_report,
    write_report,
    write_schemas,
)
from .util.paths import ensure_safe_cli_output_file

app = typer.Typer(
    name="pqc-forge",
    help="Post-Quantum Cryptography Engineering & Assurance Platform.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)
config_app = typer.Typer(help="Inspect and create configuration.", no_args_is_help=True)
inventory_app = typer.Typer(help="Heuristic cryptographic inventory.", no_args_is_help=True)
lab_app = typer.Typer(help="Known-answer and functional testing.", no_args_is_help=True)
interop_app = typer.Typer(help="Cross-provider interoperability.", no_args_is_help=True)
fuzz_app = typer.Typer(help="Adversarial testing and deterministic fuzzing.", no_args_is_help=True)
benchmark_app = typer.Typer(help="Reproducible operation benchmarks.", no_args_is_help=True)
tls_app = typer.Typer(help="Read-only TLS inspection.", no_args_is_help=True)
migrate_app = typer.Typer(help="Migration assessment and policy gates.", no_args_is_help=True)
report_app = typer.Typer(help="Render, validate, and export reports.", no_args_is_help=True)
results_app = typer.Typer(help="Inspect the local SQLite result store.", no_args_is_help=True)
providers_app = typer.Typer(help="Inspect cryptographic providers.", no_args_is_help=True)
vectors_app = typer.Typer(help="Inspect and import official test vectors.", no_args_is_help=True)
cbom_app = typer.Typer(help="Export and validate CycloneDX 1.6 CBOMs.", no_args_is_help=True)

for name, sub in (
    ("config", config_app),
    ("inventory", inventory_app),
    ("lab", lab_app),
    ("interop", interop_app),
    ("fuzz", fuzz_app),
    ("benchmark", benchmark_app),
    ("tls", tls_app),
    ("migrate", migrate_app),
    ("report", report_app),
    ("results", results_app),
    ("providers", providers_app),
    ("vectors", vectors_app),
    ("cbom", cbom_app),
):
    app.add_typer(sub, name=name)


def _fail(exc: ForgeError) -> typer.Exit:
    typer.echo(f"error: {exc.message}", err=True)
    return typer.Exit(code=int(exc.exit_code))


def _context(ctx: typer.Context) -> AppContext:
    context = ctx.obj
    if not isinstance(context, AppContext):  # pragma: no cover - defensive
        raise typer.Exit(code=int(ExitCode.FAILURE))
    return context


def _console(context: AppContext) -> Console:
    return Console(color_system="auto" if context.config.general.color else None)


def _resolve_format(
    context: AppContext, report: Any, value: str | None, output: Path | None
) -> str:
    if value:
        selected = value.lower()
    elif output is not None:
        suffix = output.suffix.lower().lstrip(".")
        selected = (
            suffix
            if suffix in {"json", "html", "sarif", "csv"}
            else context.config.reporting.default_format
        )
    else:
        selected = context.config.reporting.default_format
    allowed = supported_formats(report)
    if selected not in allowed:
        raise ValidationError(
            f"format {selected!r} is not supported for this report; choose from: {', '.join(allowed)}"
        )
    if output is not None and selected == "terminal":
        raise ValidationError(
            "terminal output cannot be written to a file; choose json, html, sarif, or csv"
        )
    return selected


def _emit(
    context: AppContext,
    report: Any,
    *,
    output_format: str | None,
    output: Path | None,
) -> str:
    """Render a report and return the selected format."""
    selected = _resolve_format(context, report, output_format, output)
    if selected == "terminal":
        render_terminal(report, _console(context))
        return selected
    if output is not None:
        path = write_report(report, selected, output)
        typer.echo(str(path))
    else:
        rendered = format_report(report, selected)
        if rendered is None:  # pragma: no cover - guarded by format validation
            raise ValidationError(f"format {selected!r} cannot be rendered")
        typer.echo(rendered, nl=False)
    return selected


def _gate_level(value: str) -> str:
    normalized = value.lower()
    if normalized not in {"none", "info", "low", "medium", "high", "critical"}:
        raise ValidationError(
            f"invalid gate level {value!r}; choose none, info, low, medium, high, or critical"
        )
    return normalized


def _report_failures(report: Any) -> bool:
    summary = getattr(report, "summary", None)
    if summary is None:
        return False
    return bool(getattr(summary, "failed", 0) or getattr(summary, "errors", 0))


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    config: Path | None = typer.Option(
        None, "--config", "-c", help="Path to a TOML configuration file."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress informational output."),
    version: bool = typer.Option(False, "--version", help="Show the version and exit."),
) -> None:
    """PQC-Forge: evidence-backed post-quantum engineering and assurance."""
    if version:
        typer.echo(f"pqc-forge {__version__}")
        raise typer.Exit(code=int(ExitCode.OK))
    try:
        active = load_config(config)
        overrides: dict[str, Any] = {}
        if verbose:
            overrides["general"] = {"log_level": "DEBUG"}
        if quiet:
            overrides.setdefault("general", {})["log_level"] = "ERROR"
        if overrides:
            from .config import merge_overrides

            active = merge_overrides(active, overrides)
        context = create_context(active)
    except ForgeError as exc:
        raise _fail(exc) from exc
    ctx.obj = context
    ctx.call_on_close(context.close)


# --------------------------------------------------------------------------- #
# Top-level conveniences
# --------------------------------------------------------------------------- #


@app.command("version")
def version_command() -> None:
    """Print the PQC-Forge version."""
    typer.echo(f"pqc-forge {__version__}")


@app.command("doctor")
def doctor_command(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Check the local environment, providers, vectors, and storage."""
    context = _context(ctx)
    result = run_doctor(context)
    if as_json:
        typer.echo(json.dumps(result, indent=2, sort_keys=True))
    else:
        table = Table(title="PQC-Forge environment", show_header=True, header_style="bold")
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for check in result["checks"]:
            table.add_row(check["name"], check["status"], check["detail"])
        _console(context).print(table)
        _console(context).print(f"Overall: [bold]{result['status']}[/bold]")
    if result["status"] == "fail":
        raise typer.Exit(code=int(ExitCode.FAILURE))


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@config_app.command("init")
def config_init(
    path: Path = typer.Argument(Path("pqc-forge.toml"), help="Destination TOML file."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing file."),
) -> None:
    """Write a fully commented default configuration file."""
    try:
        target = write_default_config(path, force=force)
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo(f"wrote {target}")


@config_app.command("show")
def config_show(ctx: typer.Context) -> None:
    """Print the effective configuration as TOML."""
    context = _context(ctx)
    typer.echo(config_to_toml(context.config), nl=False)


@config_app.command("validate")
def config_validate(
    ctx: typer.Context,
    path: Path | None = typer.Argument(None, help="Configuration file to validate."),
) -> None:
    """Validate a configuration file without running a command."""
    try:
        load_config(path)
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo("configuration is valid")


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #


@inventory_app.command("scan")
def inventory_scan(
    ctx: typer.Context,
    target: Path = typer.Argument(Path("."), help="Directory to scan."),
    output_format: str | None = typer.Option(
        None, "--format", "-f", help="terminal, json, html, sarif, or csv."
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the report to a file."),
    fail_on: str = typer.Option("none", "--fail-on", help="CI gate severity threshold."),
    fail_on_pqc_missing: bool = typer.Option(
        False, "--fail-on-pqc-missing", help="Fail when classical references exist without PQC."
    ),
    no_save: bool = typer.Option(False, "--no-save", help="Do not persist the report."),
) -> None:
    """Scan a project for cryptographic references and produce an inventory."""
    context = _context(ctx)
    try:
        report = run_scan(context, target, save=not no_save)
        _emit(context, report, output_format=output_format, output=output)
        gate = evaluate_scan_gate(
            report,
            fail_on=_gate_level(fail_on),  # type: ignore[arg-type]
            fail_on_pqc_missing=fail_on_pqc_missing,
        )
    except ForgeError as exc:
        raise _fail(exc) from exc
    if not gate.passed:
        typer.echo(f"gate failed: {gate.reason}", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))


app.command("scan")(inventory_scan)


# --------------------------------------------------------------------------- #
# Test laboratory
# --------------------------------------------------------------------------- #


def _provider_name(context: AppContext, value: str | None) -> str | None:
    if value is None:
        return None
    if value not in context.registry.names():
        raise ValidationError(
            f"unknown provider {value!r}; available: {', '.join(context.registry.names()) or 'none'}"
        )
    return value


@lab_app.command("kat")
def lab_kat(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a", help="ml-kem, ml-dsa, or slh-dsa."),
    parameter_set: list[str] = typer.Option(
        None, "--parameter-set", "-p", help="Restrict to one or more parameter sets."
    ),
    provider: str | None = typer.Option(None, "--provider", help="Provider name."),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run official known-answer tests."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        from .lab import run_kat

        active = context.provider(provider)
        vectors = load_vector_directory(context.config.lab.vector_dir)
        report = run_kat(
            active,
            algorithm,
            parameter_set or None,
            vectors,
            timeout_seconds=context.config.interop.timeout_seconds,
            config=context.config,
        )
        if not no_save:
            context.save(report)
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if _report_failures(report):
        raise typer.Exit(code=int(ExitCode.FAILURE))


@lab_app.command("functional")
def lab_functional(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a", help="ml-kem, ml-dsa, or slh-dsa."),
    parameter_set: list[str] = typer.Option(
        None, "--parameter-set", "-p", help="Restrict to one or more parameter sets."
    ),
    provider: str | None = typer.Option(None, "--provider", help="Provider name."),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run self-consistency and negative-input functional tests."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        from .lab import run_functional_tests

        active = context.provider(provider)
        report = run_functional_tests(
            active,
            algorithm,
            parameter_set or None,
            context.config,
            timeout_seconds=context.config.interop.timeout_seconds,
        )
        if not no_save:
            context.save(report)
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if _report_failures(report):
        raise typer.Exit(code=int(ExitCode.FAILURE))


@lab_app.command("run")
def lab_run(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a", help="ml-kem, ml-dsa, or slh-dsa."),
    parameter_set: list[str] = typer.Option(None, "--parameter-set", "-p"),
    provider: str | None = typer.Option(None, "--provider"),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run known-answer and functional tests together."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        kat, functional = run_tests(
            context,
            provider,
            algorithm,
            parameter_set or None,
            save=not no_save,
        )
    except ForgeError as exc:
        raise _fail(exc) from exc
    failed = False
    for label, report in (("kat", kat), ("functional", functional)):
        if report is None:
            continue
        target = output
        if output is not None:
            target = output.with_name(f"{output.stem}-{label}{output.suffix}")
        _emit(context, report, output_format=output_format, output=target)
        failed = failed or _report_failures(report)
    if failed:
        raise typer.Exit(code=int(ExitCode.FAILURE))


# --------------------------------------------------------------------------- #
# Interoperability
# --------------------------------------------------------------------------- #


@interop_app.command("run")
def interop_run(
    ctx: typer.Context,
    algorithm: list[str] = typer.Option(
        None, "--algorithm", "-a", help="Restrict to one or more algorithm families."
    ),
    parameter_set: list[str] = typer.Option(None, "--parameter-set", "-p"),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run the cross-provider interoperability matrix."""
    context = _context(ctx)
    try:
        report = run_interop_matrix(
            context,
            algorithms=algorithm or None,
            parameter_sets=parameter_set or None,
            save=not no_save,
        )
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if report.summary.failed or report.summary.errors:
        raise typer.Exit(code=int(ExitCode.FAILURE))


# --------------------------------------------------------------------------- #
# Adversarial / fuzzing
# --------------------------------------------------------------------------- #


@fuzz_app.command("suite")
def fuzz_suite(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a"),
    parameter_set: str = typer.Option(..., "--parameter-set", "-p"),
    provider: str | None = typer.Option(None, "--provider"),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run the deterministic malformed-input suite."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        report = run_fuzz_lab(
            context,
            provider,
            algorithm,
            parameter_set,
            operation="decapsulate",
            suite=True,
            save=not no_save,
        )
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if report.findings:
        raise typer.Exit(code=int(ExitCode.FAILURE))


@fuzz_app.command("run")
def fuzz_run(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a"),
    parameter_set: str = typer.Option(..., "--parameter-set", "-p"),
    operation: str = typer.Option(
        "decapsulate", "--operation", help="decapsulate (ML-KEM) or verify (signatures)."
    ),
    iterations: int | None = typer.Option(None, "--iterations", "-n"),
    seed: int | None = typer.Option(None, "--seed"),
    engine: str = typer.Option("builtin", "--engine", help="builtin or atheris."),
    provider: str | None = typer.Option(None, "--provider"),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Run a deterministic mutational fuzz campaign."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        report = run_fuzz_lab(
            context,
            provider,
            algorithm,
            parameter_set,
            operation=operation,
            iterations=iterations,
            seed=seed,
            engine=engine,
            save=not no_save,
        )
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if report.findings or report.timeouts:
        raise typer.Exit(code=int(ExitCode.FAILURE))


# --------------------------------------------------------------------------- #
# Benchmark
# --------------------------------------------------------------------------- #


@benchmark_app.command("run")
def benchmark_run(
    ctx: typer.Context,
    algorithm: str = typer.Option(..., "--algorithm", "-a"),
    parameter_set: list[str] = typer.Option(None, "--parameter-set", "-p"),
    provider: str | None = typer.Option(None, "--provider"),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Benchmark key generation and primitive operations."""
    context = _context(ctx)
    try:
        _provider_name(context, provider)
        report = run_benchmark_lab(
            context,
            provider,
            algorithm,
            parameter_set or None,
            save=not no_save,
        )
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #


@tls_app.command("inspect")
def tls_inspect(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Hostname or IP address (not a URL)."),
    port: int = typer.Option(443, "--port"),
    authorized: bool = typer.Option(
        False, "--authorized", help="Confirm you are permitted to inspect an external target."
    ),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Perform a read-only TLS inspection with explicit authorization."""
    context = _context(ctx)
    try:
        report = run_tls_inspection(
            context, target, port=port, authorized=authorized, save=not no_save
        )
        _emit(context, report, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if not report.connected:
        raise typer.Exit(code=int(ExitCode.NETWORK_ERROR))


# --------------------------------------------------------------------------- #
# Migration
# --------------------------------------------------------------------------- #


@migrate_app.command("assess")
def migrate_assess(
    ctx: typer.Context,
    target: Path = typer.Argument(Path("."), help="Project directory to assess."),
    policy: Path | None = typer.Option(None, "--policy", help="TOML or YAML policy file."),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fail_on: str = typer.Option("none", "--fail-on", help="CI gate severity threshold."),
    no_save: bool = typer.Option(False, "--no-save"),
) -> None:
    """Assess migration readiness using inventory evidence and policy."""
    context = _context(ctx)
    try:
        report = run_migration_assessment(context, target, policy_path=policy, save=not no_save)
        _emit(context, report, output_format=output_format, output=output)
        gate = evaluate_migration_gate(report, fail_on=_gate_level(fail_on))  # type: ignore[arg-type]
    except ForgeError as exc:
        raise _fail(exc) from exc
    if not gate.passed:
        typer.echo(f"gate failed: {gate.reason}", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))


app.command("assess")(migrate_assess)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #


@report_app.command("schema")
def report_schema_command(
    output: Path = typer.Option(Path("schemas"), "--output", "-o", help="Destination directory."),
) -> None:
    """Write JSON Schemas for every report type."""
    try:
        written = write_schemas(output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    for path in written:
        typer.echo(str(path))


@report_app.command("validate")
def report_validate(
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False),
    report_type: str | None = typer.Option(
        None, "--type", help="Explicit report type; inferred when omitted."
    ),
) -> None:
    """Validate a JSON report against its versioned schema."""
    try:
        data = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise _fail(ValidationError(f"cannot read report: {exc}")) from exc
    if not isinstance(data, dict):
        raise _fail(ValidationError("report must be a JSON object"))
    selected = report_type or str(data.get("report_type", ""))
    try:
        validate_report(data, selected)
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo(f"valid {selected} report")


@report_app.command("render")
def report_render(
    ctx: typer.Context,
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False),
    output_format: str | None = typer.Option(None, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Render an existing JSON report as terminal, HTML, SARIF, or CSV."""
    context = _context(ctx)
    try:
        data = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise _fail(ValidationError(f"cannot read report: {exc}")) from exc
    if not isinstance(data, dict):
        raise _fail(ValidationError("report must be a JSON object"))
    report_type = str(data.get("report_type", ""))
    try:
        model = validate_report(data, report_type)
        _emit(context, model, output_format=output_format, output=output)
    except ForgeError as exc:
        raise _fail(exc) from exc


@report_app.command("export")
def report_export(
    ctx: typer.Context,
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False),
    output_format: str = typer.Option("html", "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Export a report with a deterministic default filename when omitted."""
    context = _context(ctx)
    try:
        data = json.loads(input_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValidationError("report must be a JSON object")
        model = validate_report(data, str(data.get("report_type", "")))
        target = output or (
            context.config.general.output_dir / default_filename(model, output_format)
        )
        _emit(context, model, output_format=output_format, output=target)
    except ForgeError as exc:
        raise _fail(exc) from exc


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


@results_app.command("list")
def results_list(
    ctx: typer.Context,
    report_type: str | None = typer.Option(None, "--type"),
    limit: int = typer.Option(20, "--limit", min=1, max=1000),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List persisted report runs."""
    context = _context(ctx)
    if context.store is None:
        typer.echo("result storage is disabled", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))
    try:
        rows = context.store.list_runs(report_type=report_type, limit=limit)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if as_json:
        typer.echo(json.dumps(rows, indent=2, sort_keys=True))
        return
    table = Table(title="Persisted runs", show_header=True, header_style="bold")
    table.add_column("ID")
    table.add_column("Type")
    table.add_column("Timestamp")
    table.add_column("Target", overflow="fold")
    for row in rows:
        table.add_row(row["id"], row["report_type"], row["timestamp"], row["target"] or "")
    _console(context).print(table)


@results_app.command("show")
def results_show(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
) -> None:
    """Print one persisted report as JSON."""
    context = _context(ctx)
    if context.store is None:
        typer.echo("result storage is disabled", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))
    try:
        report = context.store.get_report(run_id)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if report is None:
        typer.echo(f"no report with id {run_id!r}", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))
    typer.echo(json.dumps(report, indent=2, sort_keys=True))


@results_app.command("delete")
def results_delete(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    yes: bool = typer.Option(False, "--yes", help="Skip confirmation."),
) -> None:
    """Delete one persisted report."""
    context = _context(ctx)
    if context.store is None:
        typer.echo("result storage is disabled", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))
    if not yes and not typer.confirm(f"Delete report {run_id}?"):
        raise typer.Exit(code=int(ExitCode.OK))
    try:
        removed = context.store.delete_report(run_id)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if not removed:
        typer.echo(f"no report with id {run_id!r}", err=True)
        raise typer.Exit(code=int(ExitCode.FAILURE))
    typer.echo(f"deleted {run_id}")


# --------------------------------------------------------------------------- #
# Providers
# --------------------------------------------------------------------------- #


@providers_app.command("list")
def providers_list(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List configured providers and probed capabilities."""
    context = _context(ctx)
    infos = context.registry.probe_all()
    if as_json:
        typer.echo(
            json.dumps([info.model_dump(mode="json") for info in infos], indent=2, sort_keys=True)
        )
        return
    table = Table(title="Providers", show_header=True, header_style="bold")
    table.add_column("Name")
    table.add_column("Available")
    table.add_column("Version")
    table.add_column("Capabilities")
    table.add_column("Detail", overflow="fold")
    for info in infos:
        capabilities = ", ".join(
            f"{cap.algorithm}:{cap.parameter_set}" for cap in info.capabilities
        )
        table.add_row(
            info.name,
            "yes" if info.available else "no",
            info.version,
            capabilities or "-",
            info.error or info.build_info.get("openssl", ""),
        )
    _console(context).print(table)


@providers_app.command("probe")
def providers_probe(
    ctx: typer.Context,
    name: str = typer.Argument(...),
) -> None:
    """Probe one provider and print its capabilities as JSON."""
    context = _context(ctx)
    try:
        info = context.registry.get(name).probe()
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo(json.dumps(info.model_dump(mode="json"), indent=2, sort_keys=True))


# --------------------------------------------------------------------------- #
# Vectors
# --------------------------------------------------------------------------- #


@vectors_app.command("list")
def vectors_list(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List bundled known-answer vector sets and provenance."""
    context = _context(ctx)
    try:
        vectors = load_vector_directory(context.config.lab.vector_dir)
    except ForgeError as exc:
        raise _fail(exc) from exc
    if as_json:
        typer.echo(
            json.dumps(
                [
                    {
                        "name": vector.name,
                        "algorithm": vector.algorithm,
                        "cases": len(vector.cases),
                        "provenance": vector.provenance.model_dump(mode="json"),
                    }
                    for vector in vectors
                ],
                indent=2,
                sort_keys=True,
            )
        )
        return
    table = Table(title="Test vectors", show_header=True, header_style="bold")
    table.add_column("Name", overflow="fold")
    table.add_column("Algorithm")
    table.add_column("Cases", justify="right")
    table.add_column("Source", overflow="fold")
    table.add_column("Revision")
    for vector in vectors:
        table.add_row(
            vector.name,
            vector.algorithm,
            str(len(vector.cases)),
            vector.provenance.source,
            vector.provenance.revision or "",
        )
    _console(context).print(table)


@vectors_app.command("import")
def vectors_import(
    prompt: Path = typer.Argument(..., exists=True, dir_okay=False),
    expected: Path = typer.Argument(..., exists=True, dir_okay=False),
    name: str = typer.Option(..., "--name", help="Human-readable vector-set name."),
    output: Path = typer.Option(..., "--output", "-o", help="Destination JSON file."),
    source: str = typer.Option(..., "--source", help="Authoritative source description."),
    url: str | None = typer.Option(None, "--url"),
    revision: str | None = typer.Option(None, "--revision"),
    license_text: str | None = typer.Option(None, "--license"),
    notes: str | None = typer.Option(None, "--notes"),
) -> None:
    """Import an official ACVP prompt/expected-result pair."""
    provenance = VectorProvenance(
        name=name,
        source=source,
        url=url,
        revision=revision,
        license=license_text,
        notes=notes,
    )
    try:
        imported = import_acvp_vectors(
            prompt,
            expected,
            name=name,
            provenance=provenance,
        )
        write_vector_file(imported.vector, output)
    except ForgeError as exc:
        raise _fail(exc) from exc
    typer.echo(
        f"wrote {output}: {imported.cases_imported} cases in "
        f"{imported.groups_imported} group(s), {len(imported.groups_skipped)} skipped"
    )
    for reason in imported.groups_skipped:
        typer.echo(f"  skipped: {reason}")


# --------------------------------------------------------------------------- #
# CBOM (CycloneDX 1.6)
# --------------------------------------------------------------------------- #


@cbom_app.command("export")
def cbom_export(
    ctx: typer.Context,
    target: Path = typer.Argument(
        Path("."),
        help="Project directory to scan, or report file when --from-report is set.",
    ),
    from_report: bool = typer.Option(
        False,
        "--from-report",
        help="Treat target as an existing PQC-Forge JSON report (inventory, tls, or migration).",
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Destination CBOM JSON file."),
    deterministic: bool = typer.Option(
        True,
        "--deterministic/--no-deterministic",
        help="Produce deterministic bom-refs, ordering, and serialNumber.",
    ),
    pretty: bool = typer.Option(True, "--pretty/--compact", help="Pretty-print JSON output."),
    validate: bool = typer.Option(
        True,
        "--validate/--no-validate",
        help="Validate the generated CBOM against CycloneDX 1.6 rules before emitting.",
    ),
    no_save: bool = typer.Option(False, "--no-save", help="Do not save intermediate scan report."),
) -> None:
    """Export a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) in JSON."""
    context = _context(ctx)
    try:
        if from_report:
            if not target.is_file():
                raise ValidationError(f"report file not found: {target}")
            try:
                raw = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValidationError(f"cannot read report: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValidationError("report must be a JSON object")
            try:
                document = cbom_from_report_dict(raw, deterministic=deterministic)
            except ValueError as exc:
                raise ValidationError(str(exc)) from exc
        else:
            scan_report = run_scan(context, target, save=not no_save)
            document = build_cbom(scan_report=scan_report, deterministic=deterministic)

        if validate:
            validate_cbom_or_raise(document.to_cdx_dict())

        rendered = render_cbom_json(document, pretty=pretty)
        if output is not None:
            destination = ensure_safe_cli_output_file(output)
            destination.write_text(rendered, encoding="utf-8")
            typer.echo(str(destination))
        else:
            typer.echo(rendered, nl=False)
    except ForgeError as exc:
        raise _fail(exc) from exc


@cbom_app.command("validate")
def cbom_validate(
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="CBOM JSON file."),
    as_json: bool = typer.Option(False, "--json", help="Emit validation result as JSON."),
) -> None:
    """Validate a JSON document against CycloneDX 1.6 CBOM rules."""
    try:
        raw = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise _fail(ValidationError(f"cannot read CBOM file: {exc}")) from exc

    result = validate_cbom(raw)
    if as_json:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    elif result.valid:
        typer.echo(
            f"valid CycloneDX {result.spec_version} CBOM "
            f"({result.cryptographic_asset_count} cryptographic assets, "
            f"{result.component_count} components)"
        )
    else:
        for err in result.errors:
            typer.echo(f"error: {err}", err=True)

    if not result.valid:
        raise typer.Exit(code=int(ExitCode.VALIDATION_FAILED))


def run() -> None:  # pragma: no cover - console entry point
    app()


if __name__ == "__main__":  # pragma: no cover
    run()
