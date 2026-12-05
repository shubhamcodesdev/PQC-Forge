"""Utility behavior: redaction, paths, timing, and platform metadata."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from pqc_forge.errors import OperationTimeout, ValidationError
from pqc_forge.util.paths import resolve_existing
from pqc_forge.util.platform import platform_info, tool_metadata, utc_now_iso
from pqc_forge.util.redact import contains_private_key_marker, redact_evidence, redact_text
from pqc_forge.util.timing import run_with_timeout


def test_private_key_block_is_redacted() -> None:
    text = (
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
    )
    redacted = redact_text(text)
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" not in redacted
    assert "[REDACTED]" in redacted


def test_common_secret_assignments_are_redacted() -> None:
    text = 'password = "hunter2hunter2"\napi_key: abcdef123456\nBearer abcdefghijklmnop'
    redacted = redact_text(text)
    assert "hunter2hunter2" not in redacted
    assert "abcdef123456" not in redacted
    assert "abcdefghijklmnop" not in redacted


def test_public_key_material_is_not_redacted() -> None:
    text = "public_key = 00112233445566778899aabbccddeeff"
    assert redact_text(text) == text


def test_evidence_is_single_line_and_bounded() -> None:
    evidence = redact_evidence("line one\nline two\twith   spaces", max_chars=32)
    assert "\n" not in evidence
    assert len(evidence) <= 32


def test_evidence_strips_terminal_control_characters() -> None:
    evidence = redact_evidence("RSA\x1b[2J\x07 usage")
    assert "\x1b" not in evidence
    assert "\x07" not in evidence
    assert "RSA" in evidence


def test_contains_private_key_marker() -> None:
    assert contains_private_key_marker("-----BEGIN OPENSSH PRIVATE KEY-----\nabc")
    assert not contains_private_key_marker("-----BEGIN PUBLIC KEY-----\nabc")


def test_resolve_existing_rejects_missing(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        resolve_existing(tmp_path / "missing")


def test_resolve_existing_returns_path(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("ok", encoding="utf-8")
    assert resolve_existing(target) == target.resolve()


def test_run_with_timeout_returns_value() -> None:
    assert run_with_timeout(lambda: 7, timeout_seconds=1.0, description="test") == 7


def test_run_with_timeout_raises() -> None:
    with pytest.raises(OperationTimeout):
        run_with_timeout(
            lambda: time.sleep(0.5),
            timeout_seconds=0.01,
            description="sleep",
        )


def test_platform_metadata_hashes_hostname() -> None:
    info = platform_info()
    assert len(info.hostname_hash) == 16
    assert info.python_version
    assert "hostname" not in info.to_dict()


def test_tool_and_timestamp_metadata() -> None:
    tool = tool_metadata()
    assert tool["name"] == "pqc-forge"
    assert tool["version"]
    assert utc_now_iso().endswith("Z")
