"""TLS target validation, authorization, and certificate parsing."""

from __future__ import annotations

import datetime as dt
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pqc_forge.config import ForgeConfig
from pqc_forge.errors import SecurityRefusal, ValidationError
from pqc_forge.tls import inspect_tls, parse_certificate, validate_target
from pqc_forge.tls import inspector as tls_inspector
from pqc_forge.tls.inspector import (
    parse_connection_established,
    parse_negotiated_group,
)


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


def test_parse_negotiated_hybrid_group() -> None:
    output = (
        "CONNECTION ESTABLISHED\n"
        "Protocol version: TLSv1.3\n"
        "Negotiated TLS1.3 group: X25519MLKEM768\n"
    )
    assert parse_negotiated_group(output) == "X25519MLKEM768"
    assert parse_connection_established(output)


def test_parse_negotiated_classical_groups() -> None:
    assert (
        parse_negotiated_group("CONNECTION ESTABLISHED\nPeer Temp Key: X25519, 253 bits\n")
        == "X25519"
    )
    assert (
        parse_negotiated_group(
            "CONNECTION ESTABLISHED\nPeer Temp Key: ECDH, prime256v1, 256 bits\n"
        )
        == "prime256v1"
    )


def test_parse_null_group_is_not_a_classical_fallback() -> None:
    output = (
        "Negotiated TLS1.3 group: <NULL>\nNew, (NONE), Cipher is (NONE)\nalert handshake failure\n"
    )
    assert parse_negotiated_group(output) is None
    assert not parse_connection_established(output)


def test_parse_local_groups_accepts_colon_and_line_separators() -> None:
    output = "secp256r1:secp384r1:secp521r1:x25519:MLKEM768:X25519MLKEM768\nSecP384r1MLKEM1024\n"
    groups = tls_inspector._parse_local_groups(output)
    assert "prime256v1" in groups
    assert "secp384r1" in groups
    assert "secp521r1" in groups
    assert "x25519" in groups
    assert "mlkem768" in groups
    assert "x25519mlkem768" in groups
    assert "secp384r1mlkem1024" in groups


def test_observe_groups_separates_supported_from_negotiated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        binary: str,
        host: str,
        port: int,
        config: ForgeConfig,
        *,
        group: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        del binary, host, port, config
        if group is None or group == "X25519MLKEM768":
            output = "CONNECTION ESTABLISHED\nNegotiated TLS1.3 group: X25519MLKEM768\n"
        else:
            output = "Negotiated TLS1.3 group: <NULL>\nNew, (NONE), Cipher is (NONE)\n"
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=output, stderr="")

    monkeypatch.setattr(tls_inspector, "_openssl_binary", lambda _config: "openssl")
    monkeypatch.setattr(tls_inspector, "_run_s_client", fake_run)
    monkeypatch.setattr(tls_inspector, "_list_local_groups", lambda _binary, _timeout: None)

    observation = tls_inspector._observe_groups("127.0.0.1", 443, ForgeConfig())
    assert observation.negotiated == "X25519MLKEM768"
    assert observation.supported == ("X25519MLKEM768",)
    assert "X25519MLKEM768" in observation.evidence["group_probes"]


def test_inspect_tls_uses_negotiated_group_not_support(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tls_inspector,
        "_handshake",
        lambda _host, _port, _config: tls_inspector._Handshake(
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            alpn=None,
            certificate_der=None,
            handshake_ms=1.0,
        ),
    )
    monkeypatch.setattr(
        tls_inspector,
        "_observe_groups",
        lambda _host, _port, _config: tls_inspector._GroupObservation(
            negotiated="X25519",
            supported=("X25519MLKEM768", "X25519"),
            evidence={},
            method="openssl s_client",
        ),
    )
    report = inspect_tls("127.0.0.1", config=ForgeConfig())
    assert report.key_exchange_group == "X25519"
    assert report.hybrid_negotiated is False
    assert report.pqc_negotiated is False
    assert report.classical_fallback is True
    assert report.evidence["supported_groups"] == ["X25519MLKEM768", "X25519"]


def test_inspect_tls_leaves_group_fields_unknown_without_openssl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tls_inspector,
        "_handshake",
        lambda _host, _port, _config: tls_inspector._Handshake(
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            alpn=None,
            certificate_der=None,
            handshake_ms=1.0,
        ),
    )
    monkeypatch.setattr(
        tls_inspector,
        "_observe_groups",
        lambda _host, _port, _config: tls_inspector._GroupObservation(
            negotiated=None,
            supported=(),
            evidence={"available": False},
            method="unavailable",
        ),
    )
    report = inspect_tls("127.0.0.1", config=ForgeConfig())
    assert report.key_exchange_group is None
    assert report.hybrid_negotiated is None
    assert report.pqc_negotiated is None
    assert report.classical_fallback is None
    assert report.evidence["negotiated_group"] is None
