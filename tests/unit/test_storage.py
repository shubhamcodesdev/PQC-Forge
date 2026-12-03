"""Local SQLite result persistence."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig
from pqc_forge.errors import StorageError
from pqc_forge.inventory import scan_project
from pqc_forge.storage import ResultStore


def test_store_round_trip(tmp_path: Path, sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    with ResultStore(tmp_path / "results.sqlite3") as store:
        run_id = store.save_report(report)
        assert len(run_id) == 32
        assert store.count() == 1
        assert store.get_report(run_id) == report.model_dump(mode="json")
        assert store.latest("inventory") is not None
        rows = store.list_runs()
        assert rows[0]["id"] == run_id
        assert rows[0]["report_type"] == "inventory"
        assert store.delete_report(run_id) is True
        assert store.delete_report(run_id) is False
        assert store.count() == 0


def test_store_rejects_private_key_material(
    tmp_path: Path, sample_project: Path, config: ForgeConfig
) -> None:
    report = scan_project(sample_project, config)
    assert report.findings
    private_key_marker = (
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
    )
    report.findings[0].evidence = private_key_marker
    with (
        ResultStore(tmp_path / "results.sqlite3") as store,
        pytest.raises(StorageError, match="private-key"),
    ):
        store.save_report(report)


def test_store_rejects_bad_limit(tmp_path: Path) -> None:
    with ResultStore(tmp_path / "results.sqlite3") as store, pytest.raises(StorageError):
        store.list_runs(limit=0)


def test_store_rejects_non_model(tmp_path: Path) -> None:
    with ResultStore(tmp_path / "results.sqlite3") as store, pytest.raises(StorageError):
        store.save_report(object())


def test_latest_without_type(tmp_path: Path, sample_project: Path, config: ForgeConfig) -> None:
    report = scan_project(sample_project, config)
    with ResultStore(tmp_path / "results.sqlite3") as store:
        store.save_report(report)
        assert store.latest() is not None
        assert store.latest("benchmark") is None
