"""Resource limits and filesystem safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.inventory import scan_project


def test_finding_limit_is_enforced(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("RSA\nECDSA\n", encoding="utf-8")
    config = merge_overrides(ForgeConfig(), {"scan": {"max_findings": 1}})
    report = scan_project(root, config)
    assert report.summary.findings_total == 1
    assert any("truncated" in error for error in report.errors)


def test_file_limit_is_enforced(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.py").write_text("RSA\n", encoding="utf-8")
    (root / "b.py").write_text("ECDSA\n", encoding="utf-8")
    config = merge_overrides(ForgeConfig(), {"scan": {"max_files": 1}})
    report = scan_project(root, config)
    assert report.summary.files_scanned == 1
    assert any("limit" in skipped.reason for skipped in report.skipped)


def test_symlinks_are_skipped_by_default(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("RSA\n", encoding="utf-8")
    link = root / "link.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    report = scan_project(root, config)
    assert all(finding.file != "link.py" for finding in report.findings)
    assert any("symlink" in skipped.reason for skipped in report.skipped)


def test_follow_symlinks_terminates_on_cycles(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    root.mkdir()
    real = root / "real"
    real.mkdir()
    (real / "app.py").write_text("RSA\n", encoding="utf-8")
    try:
        (root / "linked").symlink_to(real, target_is_directory=True)
        (real / "loop").symlink_to(root, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    following = merge_overrides(config, {"scan": {"follow_symlinks": True}})
    report = scan_project(root, following)
    assert any(finding.file.endswith("app.py") for finding in report.findings)
