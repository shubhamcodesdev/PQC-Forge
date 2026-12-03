"""Migration assessment and policy handling."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig
from pqc_forge.errors import ConfigError
from pqc_forge.migration import assess_project, load_policy, migration_limitations
from pqc_forge.models import Priority, Severity


def test_assessment_of_vulnerable_project(vulnerable_project: Path, config: ForgeConfig) -> None:
    report = assess_project(vulnerable_project, config)
    assert report.target
    assert report.readiness["level"] == "not-started"
    assert report.findings
    assert all(finding.methodology_ref for finding in report.findings)
    assert report.methodology
    assert migration_limitations()
    priorities = {finding.priority for finding in report.findings}
    assert Priority.P0 in priorities or Priority.P1 in priorities
    assert any(finding.severity is Severity.HIGH for finding in report.findings)


def test_assessment_of_mixed_project(sample_project: Path, config: ForgeConfig) -> None:
    report = assess_project(sample_project, config)
    assert report.readiness["level"] == "in-progress"
    categories = {finding.category for finding in report.findings}
    assert "pqc-adoption" in categories
    assert "protocol-configuration" in categories
    assert report.inventory_summary.pqc_references > 0


def test_policy_forbidden_algorithm(
    vulnerable_project: Path, tmp_path: Path, config: ForgeConfig
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'schema_version = 1\nforbidden_algorithms = ["RSA"]\nrequired_algorithms = ["ML-KEM"]\n',
        encoding="utf-8",
    )
    report = assess_project(vulnerable_project, config, policy_path=policy)
    ids = {finding.id for finding in report.findings}
    assert "migration-policy-forbidden-rsa" in ids
    assert "migration-policy-required-ml-kem" in ids
    forbidden = next(
        finding for finding in report.findings if finding.id == "migration-policy-forbidden-rsa"
    )
    assert forbidden.priority is Priority.P0
    assert forbidden.evidence_refs


def test_policy_load_rejects_unknown_key(tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text("schema_version = 1\nunknown_key = true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown_key"):
        load_policy(policy)


def test_policy_rejects_bad_schema(tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text("schema_version = 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="schema_version"):
        load_policy(policy)


def test_missing_policy_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_policy(tmp_path / "missing.toml")


def test_default_policy() -> None:
    policy = load_policy(None)
    assert policy.schema_version == 1
    assert policy.minimum_confidence == 0.35
