"""TLS target validation, authorization, and certificate parsing."""

from __future__ import annotations

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pqc_forge.config import ForgeConfig
from pqc_forge.errors import SecurityRefusal, ValidationError
from pqc_forge.tls import inspect_tls, parse_certificate, validate_target


def _self_signed_certificate() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqc-forge.test")])
    now = dt.datetime.now(dt.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("pqc-forge.test")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize(
    "target",
    ["example.com", "sub.example.com", "127.0.0.1", "::1", "localhost", "example.com."],
)
def test_valid_targets(target: str) -> None:
    assert validate_target(target)


@pytest.mark.parametrize(
    "target",
    ["", "https://example.com", "example.com/path", "exa mple.com", "-bad.example", "a" * 300],
)
def test_invalid_targets(target: str) -> None:
    with pytest.raises(ValidationError):
        validate_target(target)


def test_external_target_requires_authorization() -> None:
    with pytest.raises(SecurityRefusal, match="authorization"):
        inspect_tls("example.com", config=ForgeConfig(), authorized=False)


def test_loopback_is_allowed_without_flag() -> None:
    config = ForgeConfig()
    config = config.model_copy(
        update={"tls": config.tls.model_copy(update={"timeout_seconds": 0.5})}
    )
    report = inspect_tls("127.0.0.1", port=9, config=config, authorized=False)
    assert report.connected is False
    assert report.errors
    assert report.authorized is True
    assert report.limitations


def test_certificate_parsing() -> None:
    der = _self_signed_certificate()
    info = parse_certificate(der)
    assert info.subject
    assert info.issuer
    assert info.public_key_algorithm == "RSA"
    assert info.public_key_bits == 2048
    assert "DNS:pqc-forge.test" in info.san
    assert len(info.sha256_fingerprint) == 64
    assert "BEGIN" not in info.subject


def test_invalid_certificate_raises() -> None:
    with pytest.raises(Exception):
        parse_certificate(b"not a certificate")
