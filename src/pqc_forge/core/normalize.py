"""Normalize heterogeneous reports into a stable storage envelope."""

from __future__ import annotations

from typing import Any

from ..models import ReportDocument
from ..reporting import report_to_dict


def report_document(report: Any) -> ReportDocument:
    data = report_to_dict(report)
    return ReportDocument(
        schema_version=str(data.get("schema_version", "1.0")),
        report_type=str(data.get("report_type", "unknown")),
        tool=dict(data.get("tool", {})),
        timestamp=str(data.get("timestamp", "")),
        platform=dict(data.get("platform", {})),
        payload=data,
    )


def report_summary(report: Any) -> dict[str, Any]:
    data = report_to_dict(report)
    summary = data.get("summary")
    if isinstance(summary, dict):
        return summary
    readiness = data.get("readiness")
    if isinstance(readiness, dict):
        return readiness
    return {}
