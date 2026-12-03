"""Versioned report schemas and validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from ..errors import ReportError
from ..models import (
    SCHEMA_VERSION,
    BenchmarkReport,
    FunctionalReport,
    FuzzReport,
    InteropReport,
    KatReport,
    MigrationReport,
    ScanReport,
    TlsReport,
)

T = TypeVar("T", bound=BaseModel)

REPORT_MODELS: dict[str, type[BaseModel]] = {
    "inventory": ScanReport,
    "kat": KatReport,
    "functional": FunctionalReport,
    "interop": InteropReport,
    "benchmark": BenchmarkReport,
    "fuzz": FuzzReport,
    "tls": TlsReport,
    "migration": MigrationReport,
}


def validate_report(data: dict[str, Any], report_type: str) -> BaseModel:
    """Validate a report document against its versioned schema."""
    model = REPORT_MODELS.get(report_type)
    if model is None:
        raise ReportError(f"unknown report type: {report_type}")
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise ReportError(f"report does not match schema {report_type}: {exc}") from exc


def report_schema(report_type: str) -> dict[str, Any]:
    """Return the JSON Schema for a report type."""
    model = REPORT_MODELS.get(report_type)
    if model is None:
        raise ReportError(f"unknown report type: {report_type}")
    return model.model_json_schema()


def write_schemas(directory: Path) -> list[Path]:
    """Write every report JSON Schema to ``directory`` deterministically."""
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for report_type in sorted(REPORT_MODELS):
        path = directory / f"{report_type}-{SCHEMA_VERSION}.schema.json"
        path.write_text(
            json.dumps(report_schema(report_type), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        written.append(path)
    return written
