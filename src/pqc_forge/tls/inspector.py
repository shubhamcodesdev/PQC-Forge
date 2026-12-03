"""Read-only TLS inspection with explicit authorization controls.

The inspector uses Python's standard ``ssl`` module. It reports what the local
TLS stack can actually observe. Negotiated group detection is performed with
isolated, single-group handshakes because Python does not expose the selected
group on a completed handshake.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass

from ..config import ForgeConfig
from ..errors import NetworkError, SecurityRefusal, ValidationError
from ..logging import get_logger
from ..models import CertificateInfo, TlsReport
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from .certs import parse_certificate

log = get_logger("tls.inspector")

HYBRID_GROUPS = (
    "X25519MLKEM768",
    "X25519Kyber768Draft00",
    "SecP256r1MLKEM768",
)
CLASSICAL_GROUPS = ("X25519", "prime256v1")
GROUP_CANDIDATES = HYBRID_GROUPS + CLASSICAL_GROUPS


@dataclass(frozen=True, slots=True)
class _Handshake:
    tls_version: str
    cipher_suite: str
    alpn: str | None
    certificate_der: bytes | None
    handshake_ms: float


def _is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_target(host: str) -> str:
    """Validate a hostname or IP address and reject URLs and paths."""
    value = host.strip()
    if not value:
        raise ValidationError("TLS target must not be empty")
    if "://" in value or "/" in value or "\\" in value:
        raise ValidationError("TLS target must be a hostname or IP address, not a URL or path")
    if any(character.isspace() for character in value):
        raise ValidationError("TLS target must not contain whitespace")
    if len(value) > 253:
        raise ValidationError("TLS target is too long")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    labels = value.rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        raise ValidationError("TLS target is not a valid hostname")
    for label in labels:
        if len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise ValidationError("TLS target contains an invalid hostname label")
        if not all(character.isalnum() or character in {"-", "_"} for character in label):
            raise ValidationError("TLS target contains invalid characters")
    return value.rstrip(".")


def _authorize(host: str, config: ForgeConfig, authorized: bool) -> None:
    if _is_loopback(host):
        return
    if not config.tls.allow_external:
        raise SecurityRefusal(
            "external TLS inspection is disabled by configuration; enable "
            "tls.allow_external and pass --authorized to confirm authorization for a "
            "target you are permitted to test"
        )
    if config.tls.require_authorization and not authorized:
        raise SecurityRefusal(
            "external TLS inspection requires explicit authorization; pass --authorized "
            "only for targets you are permitted to test"
        )


def _handshake(host: str, port: int, config: ForgeConfig, group: str | None = None) -> _Handshake:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if group is not None:
        try:
            context.set_ecdh_curve(group)
        except (ValueError, ssl.SSLError) as exc:
            raise NetworkError(f"group {group!r} is not supported by the local TLS stack") from exc
    start = time.perf_counter_ns()
    try:
        with socket.create_connection((host, port), timeout=config.tls.timeout_seconds) as raw:
            raw.settimeout(config.tls.timeout_seconds)
            server_hostname = host if config.tls.server_name_indication else None
            with context.wrap_socket(raw, server_hostname=server_hostname) as tls_socket:
                certificate = tls_socket.getpeercert(binary_form=True)
                cipher = tls_socket.cipher()
                handshake_ms = (time.perf_counter_ns() - start) / 1_000_000
                return _Handshake(
                    tls_version=tls_socket.version() or "unknown",
                    cipher_suite=cipher[0] if cipher else "unknown",
                    alpn=tls_socket.selected_alpn_protocol(),
                    certificate_der=certificate,
                    handshake_ms=handshake_ms,
                )
    except ssl.SSLCertVerificationError as exc:
        raise NetworkError(f"TLS certificate verification failed: {exc.verify_message}") from exc
    except ssl.SSLError as exc:
        raise NetworkError(f"TLS handshake failed: {exc.reason or exc}") from exc
    except (OSError, TimeoutError) as exc:
        raise NetworkError(f"connection failed: {type(exc).__name__}: {exc}") from exc


def _probe_groups(host: str, port: int, config: ForgeConfig) -> tuple[list[str], dict[str, str]]:
    supported: list[str] = []
    evidence: dict[str, str] = {}
    for group in GROUP_CANDIDATES:
        try:
            _handshake(host, port, config, group=group)
        except NetworkError as exc:
            evidence[group] = f"not negotiated: {exc}"
            continue
        supported.append(group)
        evidence[group] = "single-group handshake succeeded"
    return supported, evidence


def inspect_tls(
    target: str,
    *,
    port: int = 443,
    config: ForgeConfig,
    authorized: bool = False,
) -> TlsReport:
    """Inspect a TLS endpoint without modifying it.

    Raises
    ------
    SecurityRefusal
        If an external target is not explicitly authorized.
    ValidationError
        If the target or port is invalid.
    """
    host = validate_target(target)
    if not 1 <= port <= 65535:
        raise ValidationError(f"invalid TCP port: {port}")
    _authorize(host, config, authorized)
    errors: list[str] = []
    certificate: CertificateInfo | None = None
    handshake: _Handshake | None = None
    try:
        handshake = _handshake(host, port, config)
    except NetworkError as exc:
        errors.append(str(exc))
        log.debug("TLS handshake failed: %s", exc)
    supported_groups: list[str] = []
    group_evidence: dict[str, str] = {}
    if handshake is not None:
        supported_groups, group_evidence = _probe_groups(host, port, config)
        if handshake.certificate_der:
            try:
                certificate = parse_certificate(handshake.certificate_der)
            except Exception as exc:
                errors.append(f"certificate parsing failed: {type(exc).__name__}: {exc}")
    hybrid_groups = [group for group in supported_groups if group in HYBRID_GROUPS]
    classical_groups = [group for group in supported_groups if group in CLASSICAL_GROUPS]
    hybrid_negotiated: bool | None
    pqc_negotiated: bool | None
    classical_fallback: bool | None
    if handshake is None:
        hybrid_negotiated = None
        pqc_negotiated = None
        classical_fallback = None
    else:
        hybrid_negotiated = bool(hybrid_groups)
        pqc_negotiated = bool(hybrid_groups)
        classical_fallback = bool(classical_groups) and not hybrid_groups
    return TlsReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        target=host,
        port=port,
        authorized=authorized or _is_loopback(host),
        connected=handshake is not None,
        tls_version=handshake.tls_version if handshake else None,
        cipher_suite=handshake.cipher_suite if handshake else None,
        key_exchange_group=hybrid_groups[0]
        if hybrid_groups
        else (classical_groups[0] if classical_groups else None),
        alpn_protocol=handshake.alpn if handshake else None,
        certificate=certificate,
        certificate_chain=[certificate] if certificate else [],
        handshake_ms=handshake.handshake_ms if handshake else None,
        hybrid_negotiated=hybrid_negotiated,
        pqc_negotiated=pqc_negotiated,
        classical_fallback=classical_fallback,
        evidence={
            "group_probe": group_evidence,
            "supported_groups": supported_groups,
            "method": "isolated single-group handshakes using Python ssl.set_ecdh_curve",
        },
        errors=errors,
        limitations=tls_limitations(),
    )


def tls_limitations() -> list[str]:
    return [
        "Python's ssl module does not expose the negotiated group of a normal handshake; group detection uses isolated single-group probes.",
        "A successful hybrid-group probe demonstrates local-stack and server support, not that the observed application connection used hybrid key exchange.",
        "The certificate chain reported here contains only the leaf certificate exposed by Python ssl.",
        "Inspection is read-only and does not attempt to exploit, downgrade, or modify the target.",
        "Certificate verification is enabled; targets with untrusted certificates are reported as connection failures.",
        "Hybrid capability is not proof of post-quantum protection; endpoint authentication may still be classical.",
    ]
