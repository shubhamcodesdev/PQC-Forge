"""Read-only TLS inspection with explicit authorization controls.

The inspector uses Python's standard ``ssl`` module for the authenticated
handshake, certificate parsing, and TLS version/cipher reporting. Python does
not expose the negotiated key-exchange group, so group detection is delegated
to the local OpenSSL ``s_client`` command when it is available.

Two distinct observations are reported:

``supported``
    Groups for which an isolated ``s_client -groups <group>`` handshake
    completed and negotiated that group. This demonstrates support by the
    local OpenSSL build and the server for that isolated connection.

``negotiated``
    The group observed on a default ``s_client`` handshake. This is the only
    value used for the ``hybrid_negotiated``, ``pqc_negotiated``, and
    ``classical_fallback`` classification. When no group can be observed, those
    fields are ``None`` rather than being inferred from support probes.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    "SecP384r1MLKEM1024",
)
PQC_ONLY_GROUPS = ("MLKEM512", "MLKEM768", "MLKEM1024")
CLASSICAL_GROUPS = ("X25519", "X448", "prime256v1", "secp384r1", "secp521r1")
GROUP_CANDIDATES = HYBRID_GROUPS + PQC_ONLY_GROUPS + CLASSICAL_GROUPS

# OpenSSL's ``-groups`` option uses IANA/OpenSSL display names that differ from
# the canonical names used in reports for the NIST curves.
_CLI_GROUP_NAMES: dict[str, str] = {
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}

_GROUP_ALIASES: dict[str, str] = {
    "p-256": "prime256v1",
    "prime256v1": "prime256v1",
    "secp256r1": "prime256v1",
    "p-384": "secp384r1",
    "secp384r1": "secp384r1",
    "p-521": "secp521r1",
    "secp521r1": "secp521r1",
    "x25519": "X25519",
    "x448": "X448",
    "mlkem512": "MLKEM512",
    "mlkem768": "MLKEM768",
    "mlkem1024": "MLKEM1024",
}

_GROUP_LINE = re.compile(
    r"^(?:Negotiated TLS1\.3 group|Negotiated group)\s*:\s*(.+?)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_TEMP_KEY_LINE = re.compile(
    r"^(?:Peer|Server) Temp Key\s*:\s*(.+?)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_UNKNOWN_GROUP_VALUES = {"<null>", "null", "none", "unknown", ""}


@dataclass(frozen=True, slots=True)
class _Handshake:
    tls_version: str
    cipher_suite: str
    alpn: str | None
    certificate_der: bytes | None
    handshake_ms: float


@dataclass(frozen=True, slots=True)
class _GroupObservation:
    """Observed negotiated group and isolated support probes."""

    negotiated: str | None
    supported: tuple[str, ...]
    evidence: dict[str, Any]
    method: str


def _is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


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


def normalize_group(name: str | None) -> str | None:
    """Normalize an OpenSSL group name for comparison and reporting."""
    if name is None:
        return None
    value = name.strip()
    if value.lower() in _UNKNOWN_GROUP_VALUES:
        return None
    return _GROUP_ALIASES.get(value.lower(), value)


def parse_negotiated_group(output: str) -> str | None:
    """Extract the negotiated group from ``openssl s_client`` output.

    TLS 1.3 connections report ``Negotiated TLS1.3 group``. TLS 1.2
    connections report the ephemeral key under ``Peer Temp Key`` (older
    OpenSSL releases call it ``Server Temp Key``). ``<NULL>`` and unknown
    values return ``None`` so callers never mistake a failed handshake for a
    classical fallback.
    """
    for match in _GROUP_LINE.finditer(output):
        candidate = match.group(1).split(",", maxsplit=1)[0]
        normalized = normalize_group(candidate)
        if normalized is not None:
            return normalized
    for match in _TEMP_KEY_LINE.finditer(output):
        parts = [part.strip() for part in match.group(1).split(",")]
        if not parts:
            continue
        first = parts[0]
        if first.upper() in {"ECDH", "DH"} and len(parts) > 1:
            candidate = parts[1]
        else:
            candidate = first
        normalized = normalize_group(candidate)
        if normalized is not None:
            return normalized
    return None


def parse_connection_established(output: str) -> bool:
    """Return true when ``s_client`` output shows a completed handshake."""
    if "CONNECTION ESTABLISHED" in output.upper():
        return True
    cipher_lines = re.findall(r"Cipher is\s+(.+?)\s*$", output, re.MULTILINE | re.IGNORECASE)
    return any(line.strip().upper() not in {"(NONE)", "NONE"} for line in cipher_lines)


def _same_group(observed: str | None, requested: str) -> bool:
    normalized_observed = normalize_group(observed)
    normalized_requested = normalize_group(requested)
    if normalized_observed is None or normalized_requested is None:
        return False
    return normalized_observed.lower() == normalized_requested.lower()


def _openssl_binary(config: ForgeConfig) -> str | None:
    candidate = config.providers.openssl_path or shutil.which("openssl")
    if not candidate:
        return None
    path = Path(candidate).expanduser()
    if not path.is_file():
        return None
    return str(path)


def _connect_target(host: str, port: int) -> str:
    if _is_ip_literal(host) and ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _run_s_client(
    binary: str,
    host: str,
    port: int,
    config: ForgeConfig,
    *,
    group: str | None = None,
) -> subprocess.CompletedProcess[str]:
    command = [
        binary,
        "s_client",
        "-connect",
        _connect_target(host, port),
        "-brief",
        "-no_ign_eof",
    ]
    if config.tls.server_name_indication and not _is_ip_literal(host):
        command.extend(["-servername", host])
    if group is not None:
        command.extend(["-groups", _CLI_GROUP_NAMES.get(group, group)])
    try:
        return subprocess.run(
            command,
            input="",
            capture_output=True,
            timeout=config.tls.timeout_seconds,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        raise NetworkError(
            f"openssl s_client exceeded {config.tls.timeout_seconds:.3f}s timeout"
        ) from exc
    except OSError as exc:
        raise NetworkError(
            f"openssl s_client could not start: {type(exc).__name__}: {exc}"
        ) from exc


def _parse_local_groups(output: str) -> set[str]:
    """Parse ``openssl list -tls-groups`` output.

    OpenSSL emits the list as a single colon-separated line on some builds and
    one group per line on others, so both separators are accepted. Values are
    normalized to the report's canonical names.
    """
    groups: set[str] = set()
    for line in output.splitlines():
        for token in re.split(r"[\s:]+", line.strip()):
            if not token:
                continue
            normalized = normalize_group(token)
            if normalized is not None:
                groups.add(normalized.lower())
    return groups


def _list_local_groups(binary: str, timeout_seconds: float) -> set[str] | None:
    try:
        result = subprocess.run(
            [binary, "list", "-tls-groups"],
            input="",
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return _parse_local_groups(result.stdout)


def _observe_groups(host: str, port: int, config: ForgeConfig) -> _GroupObservation:
    binary = _openssl_binary(config)
    if binary is None:
        return _GroupObservation(
            negotiated=None,
            supported=(),
            evidence={
                "available": False,
                "method": "openssl s_client unavailable",
                "detail": "no openssl executable was found; negotiated group is unobservable",
            },
            method="unavailable",
        )

    evidence: dict[str, Any] = {
        "available": True,
        "binary": binary,
        "method": "openssl s_client",
    }
    try:
        default_result = _run_s_client(binary, host, port, config)
    except NetworkError as exc:
        evidence["default_handshake"] = {"error": str(exc)}
        return _GroupObservation(None, (), evidence, "openssl s_client")

    default_output = default_result.stdout + default_result.stderr
    negotiated = parse_negotiated_group(default_output)
    established = parse_connection_established(default_output)
    evidence["default_handshake"] = {
        "returncode": default_result.returncode,
        "connected": established,
        "negotiated_group": negotiated,
    }

    local_groups = _list_local_groups(binary, config.tls.timeout_seconds)
    probes: dict[str, str] = {}
    supported: list[str] = []
    for group in GROUP_CANDIDATES:
        normalized_group = normalize_group(group)
        assert normalized_group is not None
        if local_groups is not None and normalized_group.lower() not in local_groups:
            probes[group] = "not offered by the local OpenSSL build"
            continue
        try:
            result = _run_s_client(binary, host, port, config, group=group)
        except NetworkError as exc:
            probes[group] = f"probe failed: {exc}"
            continue
        output = result.stdout + result.stderr
        observed = parse_negotiated_group(output)
        if parse_connection_established(output) and _same_group(observed, group):
            supported.append(group)
            probes[group] = f"isolated handshake negotiated {observed}"
        elif parse_connection_established(output):
            probes[group] = f"isolated handshake negotiated {observed or 'unknown'}"
        else:
            probes[group] = "isolated handshake did not complete"
    evidence["group_probes"] = probes
    evidence["local_groups_checked"] = local_groups is not None
    return _GroupObservation(negotiated, tuple(supported), evidence, "openssl s_client")


def _handshake(host: str, port: int, config: ForgeConfig) -> _Handshake:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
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


def _is_hybrid(group: str | None) -> bool:
    return group is not None and any(group.lower() == item.lower() for item in HYBRID_GROUPS)


def _is_pqc_only(group: str | None) -> bool:
    return group is not None and any(group.lower() == item.lower() for item in PQC_ONLY_GROUPS)


def _is_classical(group: str | None) -> bool:
    return group is not None and any(group.lower() == item.lower() for item in CLASSICAL_GROUPS)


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

    observation = _GroupObservation(None, (), {}, "unavailable")
    if handshake is not None:
        observation = _observe_groups(host, port, config)
        if handshake.certificate_der:
            try:
                certificate = parse_certificate(handshake.certificate_der)
            except Exception as exc:
                errors.append(f"certificate parsing failed: {type(exc).__name__}: {exc}")

    negotiated = observation.negotiated
    hybrid_negotiated: bool | None
    pqc_negotiated: bool | None
    classical_fallback: bool | None
    if handshake is None or negotiated is None:
        hybrid_negotiated = None
        pqc_negotiated = None
        classical_fallback = None
    elif _is_hybrid(negotiated):
        hybrid_negotiated = True
        pqc_negotiated = True
        classical_fallback = False
    elif _is_pqc_only(negotiated):
        hybrid_negotiated = False
        pqc_negotiated = True
        classical_fallback = False
    elif _is_classical(negotiated):
        hybrid_negotiated = False
        pqc_negotiated = False
        classical_fallback = True
    else:
        # A group name we do not recognize is not evidence of a classical
        # fallback. Report it as unclassified rather than guessing.
        hybrid_negotiated = None
        pqc_negotiated = None
        classical_fallback = None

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
        key_exchange_group=negotiated,
        alpn_protocol=handshake.alpn if handshake else None,
        certificate=certificate,
        certificate_chain=[certificate] if certificate else [],
        handshake_ms=handshake.handshake_ms if handshake else None,
        hybrid_negotiated=hybrid_negotiated,
        pqc_negotiated=pqc_negotiated,
        classical_fallback=classical_fallback,
        evidence={
            "group_detection": observation.evidence,
            "negotiated_group": negotiated,
            "negotiated_group_source": observation.method,
            "supported_groups": list(observation.supported),
            "method": (
                "openssl s_client default handshake for negotiated group; isolated "
                "single-group s_client handshakes for support probes"
                if observation.method == "openssl s_client"
                else observation.method
            ),
        },
        errors=errors,
        limitations=tls_limitations(),
    )


def tls_limitations() -> list[str]:
    return [
        "Python's ssl module does not expose the negotiated group; group detection uses "
        "a separate OpenSSL s_client connection when an OpenSSL binary is available.",
        "When OpenSSL is unavailable, negotiated group fields are null rather than being "
        "inferred from support probes or local-stack capabilities.",
        "Supported groups come from isolated single-group s_client handshakes; a supported "
        "group is not evidence that the default or application connection negotiated it.",
        "The negotiated group is observed on a separate default s_client handshake and may "
        "differ from the Python handshake under load balancing or connection-specific policy.",
        "The certificate chain reported here contains only the leaf certificate exposed by "
        "Python ssl.",
        "OpenSSL group probes do not validate the server certificate; only the Python "
        "handshake performs certificate verification.",
        "Inspection is read-only and does not attempt to exploit, downgrade, or modify the target.",
        "Certificate verification is enabled; targets with untrusted certificates are reported "
        "as connection failures.",
        "Hybrid capability is not proof of post-quantum protection; endpoint authentication "
        "may still be classical.",
    ]
