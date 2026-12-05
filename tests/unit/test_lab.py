"""Official test-vector loading and laboratory execution."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.lab import (
    load_vector_directory,
    run_functional_tests,
    run_kat,
    vector_file_sha256,
)
from pqc_forge.lab.vectors import KatCase
from pqc_forge.models import TestStatus as Status
from pqc_forge.providers import Provider


def test_bundled_vectors_load(provider: Provider) -> None:
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    assert len(vectors) >= 6
    families = {vector.algorithm for vector in vectors}
    assert {"ML-KEM", "ML-DSA", "SLH-DSA"} <= families
    for vector in vectors:
        assert vector.provenance.source
        assert vector.provenance.revision
        assert vector.provenance.url
        assert vector.cases


def test_vector_files_have_hashes() -> None:
    directory = ForgeConfig().lab.vector_dir
    for path in sorted(directory.glob("*.json")):
        digest = vector_file_sha256(path)
        assert len(digest) == 64
        int(digest, 16)


def test_kat_case_requires_fields() -> None:
    with pytest.raises(ValueError):
        KatCase(id="bad", parameter_set="ML-KEM-768", operation="decapsulate")


@pytest.mark.parametrize(
    ("algorithm", "expected_passes"),
    [("ml-kem", True), ("ml-dsa", True), ("slh-dsa", False)],
)
def test_known_answer_tests(provider: Provider, algorithm: str, expected_passes: bool) -> None:
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    report = run_kat(provider, algorithm, None, vectors)
    assert report.summary.failed == 0
    assert report.summary.errors == 0
    assert report.summary.total > 0
    if expected_passes:
        assert report.summary.passed > 0
    else:
        assert report.summary.passed == 0
        assert report.summary.unsupported > 0
    assert report.provenance


def test_kat_is_deterministic(provider: Provider) -> None:
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    first = run_kat(provider, "ml-kem", ["ML-KEM-768"], vectors)
    second = run_kat(provider, "ml-kem", ["ML-KEM-768"], vectors)
    assert [(item.id, item.status) for item in first.results] == [
        (item.id, item.status) for item in second.results
    ]


def test_kat_process_isolation_reports_enforceable_timeout(
    provider: Provider, config: ForgeConfig
) -> None:
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    report = run_kat(provider, "ml-kem", ["ML-KEM-768"], vectors, config=config)
    assert report.summary.errors == 0
    assert any("separate worker process" in item for item in report.limitations)


def test_kat_thread_fallback_is_reported(provider: Provider, config: ForgeConfig) -> None:
    fallback = merge_overrides(config, {"lab": {"process_isolation": False}})
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    report = run_kat(provider, "ml-kem", ["ML-KEM-768"], vectors, config=fallback)
    assert any("worker-thread timeout" in item for item in report.limitations)


@pytest.mark.parametrize("algorithm", ["ml-kem", "ml-dsa"])
def test_functional_tests(provider: Provider, config: ForgeConfig, algorithm: str) -> None:
    report = run_functional_tests(provider, algorithm, None, config)
    assert report.summary.total > 0
    assert report.summary.failed == 0
    assert report.summary.errors == 0
    assert all(result.status is not Status.FAILED for result in report.results)


def test_functional_unknown_parameter_is_unsupported(
    provider: Provider, config: ForgeConfig
) -> None:
    report = run_functional_tests(provider, "ml-kem", ["ML-KEM-512"], config)
    assert report.summary.unsupported == 1
    assert report.summary.failed == 0


def test_vector_directory_missing_returns_empty(tmp_path: Path) -> None:
    assert load_vector_directory(tmp_path / "missing") == []
