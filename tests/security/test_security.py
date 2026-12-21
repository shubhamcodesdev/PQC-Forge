"""Security-focused tests: authorization, redaction, and path safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig
from pqc_forge.errors import SecurityRefusal, ValidationError
from pqc_forge.inventory import scan_project
from pqc_forge.tls import inspect_tls, validate_target
from pqc_forge.util.paths import ensure_safe_cli_output_file, ensure_safe_output_file
from pqc_forge.util.redact import redact_text


def test_external_tls_is_refused_by_default() -> None:
    with pytest.raises(SecurityRefusal):
        inspect_tls("example.com", config=ForgeConfig())


def test_external_tls_is_refused_when_disabled() -> None:
    config = ForgeConfig()
    config.tls.allow_external = False
    with pytest.raises(SecurityRefusal):
        inspect_tls("example.com", config=config, authorized=True)


@pytest.mark.parametrize(
    "target",
    ["https://example.com", "example.com/path", "C:\\Windows", "example.com?x=1"],
)
def test_tls_targets_reject_urls_and_paths(target: str) -> None:
    with pytest.raises(ValidationError):
        validate_target(target)


def test_output_path_cannot_escape_root(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(SecurityRefusal):
        ensure_safe_output_file(tmp_path / "outside.json", root=root)


def test_output_path_inside_root(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = ensure_safe_output_file(Path("nested/report.json"), root=root)
    assert root.resolve() in target.parents


def test_output_path_refuses_dangling_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    link = root / "dangling.json"
    try:
        link.symlink_to(tmp_path / "missing.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    with pytest.raises(SecurityRefusal):
        ensure_safe_output_file(link, root=root)


def test_private_key_is_redacted_before_reporting(tmp_path: Path, config: ForgeConfig) -> None:
    root = tmp_path / "project"
    root.mkdir()
    secret = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdef\n"
        "-----END RSA PRIVATE KEY-----"
    )
    (root / "leak.py").write_text(f"{secret}\nRSA = 'legacy'\n", encoding="utf-8")
    report = scan_project(root, config)
    serialized = report.model_dump_json()
    assert "MIIEowIBAAKCAQEA1234567890abcdef" not in serialized
    assert "[REDACTED]" in serialized


def test_redaction_preserves_non_secret_text() -> None:
    text = "Use ML-KEM-768 and X25519MLKEM768 for hybrid key exchange."
    assert redact_text(text) == text


def test_cli_output_path_refuses_symlinked_parent_directory(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    try:
        sym_dir.symlink_to(real_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available in this environment")
    with pytest.raises(SecurityRefusal):
        ensure_safe_cli_output_file(sym_dir / "cbom.json")
