"""Provider abstraction and the real ``cryptography`` provider."""

from __future__ import annotations

import pytest

from pqc_forge.errors import UnsupportedCapability
from pqc_forge.models import Operation
from pqc_forge.providers.base import (
    KeyPair,
    canonical_algorithm,
    canonical_parameter_set,
    family_for,
    parameter_sets_for,
)
from pqc_forge.providers.cryptography_provider import CryptographyProvider


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ml-kem", "ML-KEM"),
        ("ML_KEM_768", "ML-KEM"),
        ("kyber768", "ML-KEM"),
        ("ml-dsa-65", "ML-DSA"),
        ("dilithium", "ML-DSA"),
        ("slh-dsa", "SLH-DSA"),
        ("sphincs+", "SLH-DSA"),
    ],
)
def test_canonical_algorithm(value: str, expected: str) -> None:
    assert canonical_algorithm(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ml_kem_768", "ML-KEM-768"),
        ("ML-KEM-1024", "ML-KEM-1024"),
        ("ml_dsa_44", "ML-DSA-44"),
        ("slh_dsa_sha2_128s", "SLH-DSA-SHA2-128s"),
        ("SLH-DSA-SHAKE-256F", "SLH-DSA-SHAKE-256f"),
    ],
)
def test_canonical_parameter_set(value: str, expected: str) -> None:
    assert canonical_parameter_set(value) == expected


def test_unknown_names_raise() -> None:
    with pytest.raises(UnsupportedCapability):
        canonical_algorithm("magic")
    with pytest.raises(UnsupportedCapability):
        canonical_parameter_set("ML-KEM-999")


def test_family_and_parameter_sets() -> None:
    assert family_for("ml-kem-768").value == "ml-kem"
    assert "ML-KEM-768" in parameter_sets_for("ml-kem")
    assert "SLH-DSA-SHA2-128s" in parameter_sets_for("slh-dsa")


def test_provider_probe_reports_real_capabilities(provider: CryptographyProvider) -> None:
    info = provider.probe()
    assert info.available is True
    assert info.version
    assert info.build_info.get("backend") == "openssl"
    names = {capability.parameter_set for capability in info.capabilities}
    assert "ML-KEM-768" in names
    assert "ML-KEM-1024" in names
    assert "ML-DSA-44" in names
    assert "ML-DSA-65" in names
    assert "ML-DSA-87" in names
    assert "SLH-DSA-SHA2-128s" not in names
    for capability in info.capabilities:
        assert Operation.KEYGEN in capability.operations


def test_probe_is_cached(provider: CryptographyProvider) -> None:
    assert provider.probe() is provider.probe()


def test_ml_kem_round_trip(provider: CryptographyProvider) -> None:
    pair = provider.keygen("ml-kem", "ML-KEM-768")
    assert len(pair.public_key) == 1184
    assert pair.private_key is not None
    assert len(pair.private_key) == 64
    shared, ciphertext = provider.encapsulate("ml-kem", "ML-KEM-768", pair.public_key)
    assert len(shared) == 32
    assert len(ciphertext) == 1088
    recovered = provider.decapsulate("ml-kem", "ML-KEM-768", pair.private_key, ciphertext)
    assert recovered == shared


def test_ml_kem_implicit_rejection(provider: CryptographyProvider) -> None:
    pair = provider.keygen("ml-kem", "ML-KEM-768")
    assert pair.private_key is not None
    shared, ciphertext = provider.encapsulate("ml-kem", "ML-KEM-768", pair.public_key)
    mutated = bytearray(ciphertext)
    mutated[0] ^= 0x80
    recovered = provider.decapsulate("ml-kem", "ML-KEM-768", pair.private_key, bytes(mutated))
    assert recovered != shared


def test_ml_dsa_round_trip(provider: CryptographyProvider) -> None:
    pair = provider.keygen("ml-dsa", "ML-DSA-65")
    assert pair.private_key is not None
    message = b"pqc-forge test message"
    signature = provider.sign("ml-dsa", "ML-DSA-65", pair.private_key, message)
    assert len(signature) == 3309
    assert provider.verify("ml-dsa", "ML-DSA-65", pair.public_key, message, signature)
    assert not provider.verify("ml-dsa", "ML-DSA-65", pair.public_key, message + b"!", signature)


def test_ml_dsa_context(provider: CryptographyProvider) -> None:
    pair = provider.keygen("ml-dsa", "ML-DSA-44")
    assert pair.private_key is not None
    message = b"context test"
    context = b"pqc-forge"
    signature = provider.sign("ml-dsa", "ML-DSA-44", pair.private_key, message, context=context)
    assert provider.verify(
        "ml-dsa", "ML-DSA-44", pair.public_key, message, signature, context=context
    )
    assert not provider.verify(
        "ml-dsa", "ML-DSA-44", pair.public_key, message, signature, context=b"other"
    )


def test_deterministic_keygen(provider: CryptographyProvider) -> None:
    seed = bytes(range(32))
    first = provider.keygen_from_seed("ml-dsa", "ML-DSA-44", seed)
    second = provider.keygen_from_seed("ml-dsa", "ML-DSA-44", seed)
    assert first.public_key == second.public_key
    assert first.private_key == second.private_key
    with pytest.raises(UnsupportedCapability):
        provider.keygen_from_seed("ml-dsa", "ML-DSA-44", b"short")


def test_keypair_repr_does_not_leak_private_key() -> None:
    pair = KeyPair(
        algorithm="ML-DSA",
        parameter_set="ML-DSA-44",
        public_key=b"public",
        private_key=b"super-secret-seed",
    )
    text = repr(pair)
    assert "super-secret-seed" not in text
    assert "<redacted>" in text


def test_validate_public_key(provider: CryptographyProvider) -> None:
    valid, reason = provider.validate_public_key("ml-kem", "ML-KEM-768", b"")
    assert valid is False
    assert reason
    pair = provider.keygen("ml-kem", "ML-KEM-768")
    assert provider.validate_public_key("ml-kem", "ML-KEM-768", pair.public_key) == (True, "")


def test_unsupported_parameter_set(provider: CryptographyProvider) -> None:
    with pytest.raises(UnsupportedCapability):
        provider.keygen("ml-kem", "ML-KEM-512")
    with pytest.raises(UnsupportedCapability):
        provider.keygen("slh-dsa", "SLH-DSA-SHA2-128s")


def test_supports_context_is_ml_dsa_only(provider: CryptographyProvider) -> None:
    assert provider.supports_context("ml-dsa", "ML-DSA-44")
    assert not provider.supports_context("ml-kem", "ML-KEM-768")
