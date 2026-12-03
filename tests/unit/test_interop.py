"""Cross-provider interoperability matrix."""

from __future__ import annotations

from pqc_forge.config import ForgeConfig
from pqc_forge.interop import run_interop
from pqc_forge.providers import ProviderRegistry


def test_self_interop_passes(registry: ProviderRegistry, config: ForgeConfig) -> None:
    report = run_interop(registry, config, algorithms=["ml-kem", "ml-dsa"])
    assert report.summary.total > 0
    assert report.summary.failed == 0
    assert report.summary.errors == 0
    assert report.summary.passed == report.summary.total
    assert report.providers
    assert all(cell.status.value == "passed" for cell in report.cells)
    assert any("not independent validation" in limitation for limitation in report.limitations)


def test_interop_restricts_parameter_sets(registry: ProviderRegistry, config: ForgeConfig) -> None:
    report = run_interop(
        registry,
        config,
        algorithms=["ml-kem"],
        parameter_sets=["ML-KEM-768"],
    )
    assert report.summary.total == 1
    assert report.cells[0].parameter_set == "ML-KEM-768"
