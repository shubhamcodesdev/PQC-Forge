"""Local SQLite persistence for reports.

Reports are stored as versioned JSON documents. Private keys and shared secrets
are never part of a report model; the store additionally refuses payloads that
contain a private-key marker as a defense-in-depth check.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import StorageError
from ..util.redact import contains_private_key_marker

SCHEMA_VERSION = 1


class ResultStore:
    """SQLite-backed report store with a small, stable API."""

    def __init__(self, path: Path) -> None:
        self.path = path.expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._connection = sqlite3.connect(str(self.path), timeout=10.0)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._initialize()
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open result store {self.path}: {exc}") from exc

    def _initialize(self) -> None:
        with self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    report_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    tool_version TEXT NOT NULL,
                    target TEXT,
                    provider TEXT,
                    summary_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_type_timestamp ON runs(report_type, timestamp DESC)"
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version) VALUES (?)", (SCHEMA_VERSION,)
            )

    def save_report(self, report: Any) -> str:
        """Persist a report and return its run identifier."""
        if not hasattr(report, "model_dump"):
            raise StorageError("only Pydantic report models can be persisted")
        payload = report.model_dump(mode="json")
        serialized = json.dumps(payload, sort_keys=True)
        if contains_private_key_marker(serialized):
            raise StorageError("refusing to persist a report containing private-key material")
        report_type = str(payload.get("report_type", "unknown"))
        timestamp = str(payload.get("timestamp", datetime.now(UTC).isoformat()))
        tool_version = str(payload.get("tool", {}).get("version", ""))
        target = payload.get("target")
        provider = payload.get("provider")
        if provider is None and payload.get("providers"):
            provider = ",".join(str(item) for item in payload["providers"])
        summary = payload.get("summary") or payload.get("readiness") or {}
        run_id = uuid.uuid4().hex
        try:
            with self._connection:
                self._connection.execute(
                    """
                    INSERT INTO runs
                    (id, report_type, timestamp, tool_version, target, provider, summary_json, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        report_type,
                        timestamp,
                        tool_version,
                        str(target) if target is not None else None,
                        str(provider) if provider is not None else None,
                        json.dumps(summary, sort_keys=True),
                        serialized,
                        datetime.now(UTC).isoformat(),
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"cannot save report: {exc}") from exc
        return run_id

    def get_report(self, run_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT payload_json FROM runs WHERE id = ?", (run_id,)
        ).fetchone()
        if row is None:
            return None
        payload = json.loads(row["payload_json"])
        if not isinstance(payload, dict):
            raise StorageError("stored report payload is not a JSON object")
        return payload

    def latest(self, report_type: str | None = None) -> dict[str, Any] | None:
        if report_type is None:
            row = self._connection.execute(
                "SELECT payload_json FROM runs ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        else:
            row = self._connection.execute(
                "SELECT payload_json FROM runs WHERE report_type = ? ORDER BY created_at DESC LIMIT 1",
                (report_type,),
            ).fetchone()
        if row is None:
            return None
        payload = json.loads(row["payload_json"])
        if not isinstance(payload, dict):
            raise StorageError("stored report payload is not a JSON object")
        return payload

    def list_runs(self, *, report_type: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if limit < 1 or limit > 1000:
            raise StorageError("limit must be between 1 and 1000")
        if report_type is None:
            rows = self._connection.execute(
                "SELECT id, report_type, timestamp, tool_version, target, provider, summary_json "
                "FROM runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT id, report_type, timestamp, tool_version, target, provider, summary_json "
                "FROM runs WHERE report_type = ? ORDER BY created_at DESC LIMIT ?",
                (report_type, limit),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "report_type": row["report_type"],
                "timestamp": row["timestamp"],
                "tool_version": row["tool_version"],
                "target": row["target"],
                "provider": row["provider"],
                "summary": json.loads(row["summary_json"]),
            }
            for row in rows
        ]

    def delete_report(self, run_id: str) -> bool:
        with self._connection:
            cursor = self._connection.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        return cursor.rowcount > 0

    def count(self) -> int:
        row = self._connection.execute("SELECT COUNT(*) AS count FROM runs").fetchone()
        return int(row["count"])

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> ResultStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
