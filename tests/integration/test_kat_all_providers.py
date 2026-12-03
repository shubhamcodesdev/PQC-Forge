"""Known-answer coverage across every available provider."""

from __future__ import annotations

import pytest

from pqc_forge.config import ForgeConfig
from pqc_forge.lab import load_vector_directory, run_kat
from pqc_forge.providers import ProviderRegistry


@pytest.mark.parametrize("algorithm", ["ml-kem", "ml-dsa", "slh-dsa"])
def test_available_providers_never_fail_kat(registry: ProviderRegistry, algorithm: str) -> None:
    vectors = load_vector_directory(ForgeConfig().lab.vector_dir)
    providers = registry.available()
    if not providers:
        pytest.skip("no providers are available")
    for provider in providers:
        report = run_kat(provider, algorithm, None, vectors)
        assert report.summary.failed == 0
        assert report.summary.errors == 0
        assert report.summary.total > 0
