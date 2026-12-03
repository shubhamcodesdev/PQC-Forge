"""Shared pytest fixtures.

Fixtures never depend on the developer's real home directory or the bundled
result store. Every mutable path points into ``tmp_path``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_forge.config import ForgeConfig, config_to_toml, merge_overrides
from pqc_forge.providers import Provider, ProviderRegistry, build_registry


@pytest.fixture
def config(tmp_path: Path) -> ForgeConfig:
    """A fully isolated configuration with deterministic, small workloads."""
    return merge_overrides(
        ForgeConfig(),
        {
            "general": {
                "data_dir": str(tmp_path / "data"),
                "output_dir": str(tmp_path / "output"),
                "color": False,
            },
            "storage": {"enabled": False, "path": str(tmp_path / "results.sqlite3")},
            "adversarial": {
                "corpus_dir": str(tmp_path / "corpus"),
                "max_iterations": 25,
            },
            "benchmark": {
                "warmup_iterations": 1,
                "trials": 5,
                "measure_memory": False,
            },
            "tls": {"timeout_seconds": 1.0},
        },
    )


@pytest.fixture
def config_file(tmp_path: Path, config: ForgeConfig) -> Path:
    """Write the isolated configuration to a TOML file for CLI tests."""
    path = tmp_path / "pqc-forge.toml"
    path.write_text(config_to_toml(config), encoding="utf-8")
    return path


@pytest.fixture(scope="session")
def registry() -> ProviderRegistry:
    instance = build_registry(ForgeConfig())
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture(scope="session")
def provider(registry: ProviderRegistry) -> Provider:
    candidate = registry.get("cryptography")
    if not candidate.probe().available:
        pytest.skip("the cryptography provider is not available in this environment")
    return candidate


@pytest.fixture
def sample_project(tmp_path: Path) -> Path:
    """A small synthetic project with classical, PQC, and TLS references."""
    root = tmp_path / "sample-project"
    root.mkdir()
    (root / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "peer = ec.generate_private_key(ec.SECP256R1())\n",
        encoding="utf-8",
    )
    (root / "server.yaml").write_text(
        "ssl_protocols: [TLSv1.1, TLSv1.2]\ncipher_suites:\n  - ECDHE-RSA-AES256-GCM-SHA384\n",
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "We are evaluating ML-KEM-768 and X25519MLKEM768 for the next release.\n",
        encoding="utf-8",
    )
    (root / "suppressed.py").write_text(
        "legacy = 'ECDSA'  # pqc-forge: ignore\n",
        encoding="utf-8",
    )
    return root


@pytest.fixture
def vulnerable_project(tmp_path: Path) -> Path:
    root = tmp_path / "vulnerable-project"
    root.mkdir()
    (root / "service.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (root / "tls.conf").write_text(
        "ssl_protocols = TLSv1.0\nciphers = ECDHE-RSA-AES128-GCM-SHA256\n",
        encoding="utf-8",
    )
    return root
