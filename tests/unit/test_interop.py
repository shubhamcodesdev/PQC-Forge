"""Cross-provider interoperability matrix."""

from __future__ import annotations

from pqc_forge.config import ForgeConfig
from pqc_forge.interop import run_interop
from pqc_forge.interop.matrix import classify_provider_independence
from pqc_forge.models import Operation, ProviderIndependence
from pqc_forge.providers import ProviderRegistry


def test_provider_independence_classification() -> None:
    independence, detail = classify_provider_independence("cryptography", "openssl")
    assert independence is ProviderIndependence.SHARED_BACKEND
    assert "OpenSSL" in detail

    independence, _ = classify_provider_independence("liboqs", "cryptography")
    assert independence is ProviderIndependence.INDEPENDENT

    independence, _ = classify_provider_independence("openssl", "openssl")
    assert independence is ProviderIndependence.SELF

    independence, _ = classify_provider_independence("plugin-a", "plugin-b")
    assert independence is ProviderIndependence.UNKNOWN


def test_interop_matrix_has_no_failures(registry: ProviderRegistry, config: ForgeConfig) -> None:
    report = run_interop(registry, config, algorithms=["ml-kem", "ml-dsa"])
    assert report.summary.total > 0
    assert report.summary.failed == 0
    assert report.summary.errors == 0
    assert report.summary.passed > 0
    assert report.summary.passed + report.summary.unsupported + report.summary.skipped == (
        report.summary.total
    )
    assert report.providers
    assert any(cell.status.value == "passed" for cell in report.cells)
    assert any("not independent validation" in limitation for limitation in report.limitations)
    assert report.independence["claim"] in {
        ProviderIndependence.INDEPENDENT.value,
        ProviderIndependence.SHARED_BACKEND.value,
        ProviderIndependence.SELF.value,
    }
    assert (
        report.summary.independent_passed
        + report.summary.shared_backend_passed
        + (report.summary.self_passed)
        == report.summary.passed
    )


def test_interop_restricts_parameter_sets(registry: ProviderRegistry, config: ForgeConfig) -> None:
    report = run_interop(
        registry,
        config,
        algorithms=["ml-kem"],
        parameter_sets=["ML-KEM-768"],
    )
    available = registry.available()
    producers = [
        provider
        for provider in available
        if provider.supports("ML-KEM", "ML-KEM-768", Operation.KEYGEN)
    ]
    consumers = [
        provider
        for provider in available
        if provider.supports("ML-KEM", "ML-KEM-768", Operation.ENCAPSULATE)
    ]
    expected = len(producers) * len(consumers)
    if not config.interop.include_self_interop:
        expected = sum(
            1 for producer in producers for consumer in consumers if producer.name != consumer.name
        )
    assert report.summary.total == expected
    assert {cell.parameter_set for cell in report.cells} == {"ML-KEM-768"}
