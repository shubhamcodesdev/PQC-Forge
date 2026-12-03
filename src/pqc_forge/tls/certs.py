"""X.509 certificate metadata extraction without exposing private material."""

from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from ..models import CertificateInfo


def _public_key_details(cert: x509.Certificate) -> tuple[str, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC ({key.curve.name})", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, None


def _san_values(cert: x509.Certificate) -> list[str]:
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    values: list[str] = []
    for dns in extension.value.get_values_for_type(x509.DNSName):
        values.append(f"DNS:{dns}")
    for ip in extension.value.get_values_for_type(x509.IPAddress):
        values.append(f"IP:{ip}")
    for uri in extension.value.get_values_for_type(x509.UniformResourceIdentifier):
        values.append(f"URI:{uri}")
    return values


def parse_certificate(der: bytes) -> CertificateInfo:
    """Parse DER certificate bytes into stable, non-secret metadata."""
    cert = x509.load_der_x509_certificate(der)
    public_algorithm, public_bits = _public_key_details(cert)
    try:
        signature_algorithm = cert.signature_algorithm_oid._name
    except AttributeError:
        signature_algorithm = cert.signature_algorithm_oid.dotted_string
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        signature_algorithm=signature_algorithm,
        public_key_algorithm=public_algorithm,
        public_key_bits=public_bits,
        san=_san_values(cert),
        sha256_fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
    )
