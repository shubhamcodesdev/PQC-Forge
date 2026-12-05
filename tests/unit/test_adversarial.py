"""Deterministic adversarial testing and fuzzing."""

from __future__ import annotations

import pytest

from pqc_forge.adversarial import load_corpus, run_adversarial_suite, run_fuzz
from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.errors import UnsupportedCapability
from pqc_forge.providers import Provider


@pytest.mark.parametrize(
    ("algorithm", "parameter_set"),
    [("ml-kem", "ML-KEM-768"), ("ml-dsa", "ML-DSA-44")],
)
def test_adversarial_suite_runs(
    provider: Provider, config: ForgeConfig, algorithm: str, parameter_set: str
) -> None:
    report = run_adversarial_suite(provider, algorithm, parameter_set, config)
    assert report.iterations == len(report.cases)
    assert report.iterations > 0
    assert report.crashes == 0
    assert report.findings == []
    assert all(case.outcome for case in report.cases)
    assert all(
        case.artifact_sha256 is None or len(case.artifact_sha256) == 64 for case in report.cases
    )
    assert report.limitations


def test_adversarial_suite_uses_process_isolation(provider: Provider, config: ForgeConfig) -> None:
    report = run_adversarial_suite(provider, "ml-kem", "ML-KEM-768", config)
    assert any("separate worker process" in limitation for limitation in report.limitations)


def test_adversarial_thread_fallback_is_reported(provider: Provider, config: ForgeConfig) -> None:
    fallback = merge_overrides(config, {"adversarial": {"process_isolation": False}})
    report = run_adversarial_suite(provider, "ml-kem", "ML-KEM-768", fallback)
    assert any("worker thread" in limitation for limitation in report.limitations)
    assert any("disabled by configuration" in limitation for limitation in report.limitations)


def test_fuzz_kem(provider: Provider, config: ForgeConfig) -> None:
    report = run_fuzz(
        provider,
        "ml-kem",
        "ML-KEM-768",
        operation="decapsulate",
        config=config,
        iterations=10,
        seed=1234,
    )
    assert report.iterations == 10
    assert report.seed == 1234
    assert report.timeouts == 0
    assert report.findings == []
    assert report.engine == "builtin-mutational"


def test_fuzz_signature(provider: Provider, config: ForgeConfig) -> None:
    report = run_fuzz(
        provider,
        "ml-dsa",
        "ML-DSA-44",
        operation="verify",
        config=config,
        iterations=10,
        seed=99,
    )
    assert report.iterations == 10
    assert report.findings == []


def test_fuzz_is_reproducible(provider: Provider, config: ForgeConfig) -> None:
    first = run_fuzz(
        provider,
        "ml-kem",
        "ML-KEM-768",
        operation="decapsulate",
        config=config,
        iterations=5,
        seed=7,
    )
    second = run_fuzz(
        provider,
        "ml-kem",
        "ML-KEM-768",
        operation="decapsulate",
        config=config,
        iterations=5,
        seed=7,
    )
    assert [case.artifact_sha256 for case in first.cases] == [
        case.artifact_sha256 for case in second.cases
    ]


def test_fuzz_rejects_unsupported_operation(provider: Provider, config: ForgeConfig) -> None:
    with pytest.raises(UnsupportedCapability):
        run_fuzz(
            provider,
            "ml-kem",
            "ML-KEM-768",
            operation="sign",
            config=config,
            iterations=1,
        )


def test_atheris_is_reported_unavailable(provider: Provider, config: ForgeConfig) -> None:
    with pytest.raises(UnsupportedCapability, match="Atheris"):
        run_fuzz(
            provider,
            "ml-kem",
            "ML-KEM-768",
            operation="decapsulate",
            config=config,
            engine="atheris",
        )


def test_missing_corpus_is_empty(tmp_path) -> None:
    corpus = load_corpus(tmp_path / "missing.json")
    assert corpus.entries == []
