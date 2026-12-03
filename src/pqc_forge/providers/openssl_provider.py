"""Provider backed by an external OpenSSL 3.5+ command-line binary.

OpenSSL 3.5 is the first release that ships standardized ML-KEM, ML-DSA and
SLH-DSA implementations. Because CLI syntax and algorithm availability vary
between builds, this provider performs a complete generate/encapsulate/
decapsulate or sign/verify round-trip during probing. An algorithm is only
advertised when the round-trip succeeds on the local binary.

All temporary key material is written to a private temporary directory and
removed immediately. Command output is never logged verbatim.
"""

from __future__ import annotations

import base64
import binascii
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import ProviderUnavailable, UnsupportedCapability
from ..logging import get_logger
from ..models import AlgorithmFamily, Capability, Operation, ProviderInfo
from ..util.platform import utc_now_iso
from ..util.tempfiles import secure_tempdir
from .base import (
    ML_DSA_PARAMETER_SETS,
    ML_KEM_PARAMETER_SETS,
    KeyPair,
    Provider,
    canonical_algorithm,
    canonical_parameter_set,
)

log = get_logger("providers.openssl")

_KEM_SIZES: dict[str, tuple[int, int, int]] = {
    "ML-KEM-512": (800, 64, 768),
    "ML-KEM-768": (1184, 64, 1088),
    "ML-KEM-1024": (1568, 64, 1568),
}
_DSA_SIZES: dict[str, tuple[int, int, int]] = {
    "ML-DSA-44": (1312, 32, 2420),
    "ML-DSA-65": (1952, 32, 3309),
    "ML-DSA-87": (2592, 32, 4627),
}
_SLH_PATTERN = re.compile(r"\bSLH-DSA-(?:SHA2|SHAKE)-(?:128|192|256)(?:s|f)\b", re.IGNORECASE)

# Object identifiers for the standardized post-quantum key types. OpenSSL emits
# SubjectPublicKeyInfo/PKCS#8 containers; these OIDs let us rebuild the
# containers when only raw key bytes are available.
_OIDS: dict[str, str] = {
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
}


def _public_size(parameter_set: str) -> int | None:
    if parameter_set in _KEM_SIZES:
        return _KEM_SIZES[parameter_set][0]
    if parameter_set in _DSA_SIZES:
        return _DSA_SIZES[parameter_set][0]
    return None


def _seed_size(parameter_set: str) -> int | None:
    if parameter_set in _KEM_SIZES:
        return _KEM_SIZES[parameter_set][1]
    if parameter_set in _DSA_SIZES:
        return _DSA_SIZES[parameter_set][1]
    return None


def _private_class(parameter_set: str) -> Any | None:
    """Return the ``cryptography`` private-key class for a parameter set, if any."""

    family = canonical_algorithm(parameter_set)
    suffix = parameter_set.rsplit("-", maxsplit=1)[-1]
    if family == "ML-KEM":
        from cryptography.hazmat.primitives.asymmetric import mlkem

        return getattr(mlkem, f"MLKEM{suffix}PrivateKey", None)
    if family == "ML-DSA":
        from cryptography.hazmat.primitives.asymmetric import mldsa

        return getattr(mldsa, f"MLDSA{suffix}PrivateKey", None)
    return None


def _der_length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def _der_oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        remaining = part
        chunk = [remaining & 0x7F]
        remaining >>= 7
        while remaining:
            chunk.append((remaining & 0x7F) | 0x80)
            remaining >>= 7
        body += bytes(reversed(chunk))
    return _der_tlv(0x06, body)


def _der_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("truncated DER element")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return tag, data[offset:end], end


def _spki_to_raw(der: bytes, expected: int | None) -> bytes | None:
    """Extract the raw public key from a SubjectPublicKeyInfo structure."""

    try:
        tag, body, end = _der_read(der, 0)
        if tag != 0x30 or end != len(der):
            return None
        tag, _, offset = _der_read(body, 0)
        if tag != 0x30:  # AlgorithmIdentifier
            return None
        tag, bits, end = _der_read(body, offset)
        if tag != 0x03 or end != len(body) or not bits or bits[0] != 0:
            return None
        raw = bits[1:]
    except ValueError:
        return None
    if expected is not None and len(raw) != expected:
        return None
    return raw


def _raw_to_spki(raw: bytes, parameter_set: str) -> bytes:
    oid = _OIDS.get(parameter_set)
    if oid is None:
        raise UnsupportedCapability(
            f"no SubjectPublicKeyInfo object identifier is known for {parameter_set}"
        )
    algorithm = _der_tlv(0x30, _der_oid(oid))
    return _der_tlv(0x30, algorithm + _der_tlv(0x03, b"\x00" + raw))


def _pkcs8_to_seed(pem: bytes, expected: int | None) -> bytes | None:
    """Extract the seed from an OpenSSL PKCS#8 ML-KEM/ML-DSA private key.

    OpenSSL stores the seed as the first OCTET STRING inside the algorithm
    specific private key structure. Parsing it avoids depending on a particular
    ``cryptography`` release understanding every parameter set.
    """

    try:
        text = pem.decode("ascii")
    except UnicodeDecodeError:
        return None
    if "-----BEGIN" not in text:
        return None
    encoded = "".join(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("-----")
    )
    try:
        der = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        tag, body, end = _der_read(der, 0)
        if tag != 0x30 or end != len(der):
            return None
        tag, _, offset = _der_read(body, 0)  # version
        if tag != 0x02:
            return None
        tag, _, offset = _der_read(body, offset)  # AlgorithmIdentifier
        if tag != 0x30:
            return None
        tag, inner, end = _der_read(body, offset)  # OCTET STRING privateKey
        if tag != 0x04 or end != len(body):
            return None
        tag, inner_body, end = _der_read(inner, 0)
        if tag != 0x30 or end != len(inner):
            return None
        tag, seed, _ = _der_read(inner_body, 0)
        if tag != 0x04:
            return None
    except ValueError:
        return None
    if expected is not None and len(seed) != expected:
        return None
    return seed


@dataclass(frozen=True, slots=True)
class _ProbeResult:
    capability: Capability | None
    error: str | None


class OpenSSLCLIProvider(Provider):
    """Dynamic OpenSSL CLI provider. Availability is probed, never assumed."""

    name = "openssl"

    def __init__(self, *, openssl_path: str | None = None, timeout_seconds: float = 10.0) -> None:
        self._requested_path = openssl_path
        self._timeout = timeout_seconds
        self._binary: str | None = None
        self._version: str = "unavailable"
        self._info: ProviderInfo | None = None

    # -- Process helpers -------------------------------------------------
    def _resolve_binary(self) -> str | None:
        if self._binary is not None:
            return self._binary
        candidate = self._requested_path or shutil.which("openssl")
        if not candidate:
            return None
        path = Path(candidate).expanduser()
        if not path.is_file():
            return None
        self._binary = str(path)
        return self._binary

    def _run(
        self, args: list[str], *, input_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        binary = self._resolve_binary()
        if binary is None:
            raise ProviderUnavailable("openssl executable was not found")
        command = [binary, *args]
        try:
            return subprocess.run(
                command,
                input=input_bytes,
                capture_output=True,
                timeout=self._timeout,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ProviderUnavailable(f"openssl invocation failed: {type(exc).__name__}") from exc

    def _run_ok(self, args: list[str], *, input_bytes: bytes | None = None) -> bytes:
        result = self._run(args, input_bytes=input_bytes)
        if result.returncode != 0:
            stderr = result.stderr.decode("utf-8", errors="replace").strip()
            raise ProviderUnavailable(f"openssl {' '.join(args[:2])} failed: {stderr[:300]}")
        return result.stdout

    def _version_string(self) -> str:
        if not self._resolve_binary():
            return "unavailable"
        try:
            output = self._run_ok(["version"]).decode("utf-8", errors="replace").strip()
        except ProviderUnavailable:
            return "unknown"
        match = re.search(r"OpenSSL\s+([0-9][^\s]*)", output)
        return match.group(1) if match else output.splitlines()[0][:80]

    def _list(self, kind: str) -> str:
        try:
            return self._run_ok(["list", kind]).decode("utf-8", errors="replace")
        except ProviderUnavailable:
            return ""

    # -- Capability probing ---------------------------------------------
    def _kem_candidates(self) -> list[str]:
        listing = self._list("-kem-algorithms")
        found: set[str] = set()
        for parameter_set in ML_KEM_PARAMETER_SETS:
            if parameter_set.lower() in listing.lower():
                found.add(parameter_set)
        return sorted(found)

    def _signature_candidates(self) -> list[tuple[str, str]]:
        listing = self._list("-signature-algorithms")
        found: list[tuple[str, str]] = []
        for parameter_set in ML_DSA_PARAMETER_SETS:
            if parameter_set.lower() in listing.lower():
                found.append(("ML-DSA", parameter_set))
        for match in _SLH_PATTERN.finditer(listing):
            found.append(("SLH-DSA", match.group(0).upper()))
        # Deterministic order and deduplication.
        return sorted(set(found))

    def _probe_kem(self, parameter_set: str) -> _ProbeResult:
        if not self._resolve_binary():
            return _ProbeResult(None, "openssl executable not found")
        try:
            with secure_tempdir() as directory:
                key = directory / "key.pem"
                public_pem = directory / "pub.pem"
                ciphertext = directory / "ct.bin"
                secret_one = directory / "ss1.bin"
                secret_two = directory / "ss2.bin"
                self._run_ok(["genpkey", "-algorithm", parameter_set, "-out", str(key)])
                self._run_ok(["pkey", "-in", str(key), "-pubout", "-out", str(public_pem)])
                self._run_ok(
                    [
                        "pkeyutl",
                        "-encap",
                        "-inkey",
                        str(public_pem),
                        "-pubin",
                        "-out",
                        str(ciphertext),
                        "-secret",
                        str(secret_one),
                    ]
                )
                self._run_ok(
                    [
                        "pkeyutl",
                        "-decap",
                        "-inkey",
                        str(key),
                        "-in",
                        str(ciphertext),
                        "-secret",
                        str(secret_two),
                    ]
                )
                if secret_one.read_bytes() != secret_two.read_bytes():
                    return _ProbeResult(None, "encapsulation round-trip mismatch")
        except (OSError, ProviderUnavailable) as exc:
            return _ProbeResult(None, str(exc))
        pk_bytes, seed_bytes, ct_bytes = _KEM_SIZES.get(parameter_set, (None, None, None))
        return _ProbeResult(
            Capability(
                algorithm="ML-KEM",
                family=AlgorithmFamily.ML_KEM,
                parameter_set=parameter_set,
                operations=[Operation.KEYGEN, Operation.ENCAPSULATE, Operation.DECAPSULATE],
                public_key_bytes=pk_bytes,
                private_key_bytes=seed_bytes,
                ciphertext_bytes=ct_bytes,
                seed_bytes=seed_bytes,
                notes="external OpenSSL CLI provider",
            ),
            None,
        )

    def _probe_signature(self, algorithm: str, parameter_set: str) -> _ProbeResult:
        if not self._resolve_binary():
            return _ProbeResult(None, "openssl executable not found")
        try:
            with secure_tempdir() as directory:
                key = directory / "key.pem"
                public_pem = directory / "pub.pem"
                message = directory / "message.bin"
                signature = directory / "signature.bin"
                message.write_bytes(b"pqc-forge openssl provider probe")
                self._run_ok(["genpkey", "-algorithm", parameter_set, "-out", str(key)])
                self._run_ok(["pkey", "-in", str(key), "-pubout", "-out", str(public_pem)])
                signed = self._run(
                    [
                        "pkeyutl",
                        "-sign",
                        "-rawin",
                        "-inkey",
                        str(key),
                        "-in",
                        str(message),
                        "-out",
                        str(signature),
                    ]
                )
                if signed.returncode != 0:
                    self._run_ok(
                        [
                            "pkeyutl",
                            "-sign",
                            "-inkey",
                            str(key),
                            "-in",
                            str(message),
                            "-out",
                            str(signature),
                        ]
                    )
                verified = self._run(
                    [
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-inkey",
                        str(public_pem),
                        "-rawin",
                        "-in",
                        str(message),
                        "-sigfile",
                        str(signature),
                    ]
                )
                if verified.returncode != 0:
                    self._run_ok(
                        [
                            "pkeyutl",
                            "-verify",
                            "-pubin",
                            "-inkey",
                            str(public_pem),
                            "-in",
                            str(message),
                            "-sigfile",
                            str(signature),
                        ]
                    )
        except (OSError, ProviderUnavailable) as exc:
            return _ProbeResult(None, str(exc))
        pk_bytes, seed_bytes, sig_bytes = _DSA_SIZES.get(parameter_set, (None, None, None))
        family = AlgorithmFamily.ML_DSA if algorithm == "ML-DSA" else AlgorithmFamily.SLH_DSA
        return _ProbeResult(
            Capability(
                algorithm=algorithm,
                family=family,
                parameter_set=parameter_set,
                operations=[Operation.KEYGEN, Operation.SIGN, Operation.VERIFY],
                public_key_bytes=pk_bytes,
                private_key_bytes=seed_bytes,
                signature_bytes=sig_bytes,
                seed_bytes=seed_bytes,
                notes="external OpenSSL CLI provider",
            ),
            None,
        )

    def probe(self) -> ProviderInfo:
        if self._info is not None:
            return self._info
        binary = self._resolve_binary()
        if binary is None:
            self._info = ProviderInfo(
                name=self.name,
                version="unavailable",
                available=False,
                error="openssl executable was not found on PATH",
                probed_at=utc_now_iso(),
            )
            return self._info
        self._version = self._version_string()
        capabilities: list[Capability] = []
        failures: list[str] = []
        for parameter_set in self._kem_candidates():
            result = self._probe_kem(parameter_set)
            if result.capability:
                capabilities.append(result.capability)
            elif result.error:
                failures.append(f"{parameter_set}: {result.error}")
        for algorithm, parameter_set in self._signature_candidates():
            result = self._probe_signature(algorithm, parameter_set)
            if result.capability:
                capabilities.append(result.capability)
            elif result.error:
                failures.append(f"{parameter_set}: {result.error}")
        available = bool(capabilities)
        error = None
        if not available:
            error = "; ".join(failures) or "no post-quantum algorithms were reported by openssl"
        self._info = ProviderInfo(
            name=self.name,
            version=self._version,
            available=available,
            build_info={"binary": binary, "version_output": self._version},
            capabilities=capabilities,
            error=error,
            probed_at=utc_now_iso(),
        )
        return self._info

    def capabilities(self) -> list[Capability]:
        return self.probe().capabilities

    # -- Key encoding helpers -------------------------------------------
    @staticmethod
    def _load_private(pem: bytes) -> Any:
        from cryptography.hazmat.primitives import serialization

        return serialization.load_pem_private_key(pem, password=None)

    @staticmethod
    def _public_to_raw(der: bytes, parameter_set: str) -> bytes | None:
        raw = _spki_to_raw(der, _public_size(parameter_set))
        if raw is not None:
            return raw
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization

        try:
            key = serialization.load_der_public_key(der)
            raw_bytes = getattr(key, "public_bytes_raw", None)
            return bytes(raw_bytes()) if raw_bytes is not None else None
        except (ValueError, TypeError, AttributeError, UnsupportedAlgorithm):
            return None

    @staticmethod
    def _private_to_raw(pem: bytes, parameter_set: str) -> bytes | None:
        seed = _pkcs8_to_seed(pem, _seed_size(parameter_set))
        if seed is not None:
            return seed
        from cryptography.exceptions import UnsupportedAlgorithm

        try:
            key = OpenSSLCLIProvider._load_private(pem)
            raw_bytes = getattr(key, "private_bytes_raw", None)
            return bytes(raw_bytes()) if raw_bytes is not None else None
        except (ValueError, TypeError, AttributeError, UnsupportedAlgorithm):
            return None

    def _require_binary(self) -> None:
        if not self._resolve_binary():
            raise ProviderUnavailable("openssl executable was not found on PATH")

    # -- Operations ------------------------------------------------------
    def keygen(self, algorithm: str, parameter_set: str) -> KeyPair:
        self._require_binary()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.KEYGEN)
        with secure_tempdir() as directory:
            key_path = directory / "key.pem"
            public_path = directory / "pub.der"
            self._run_ok(["genpkey", "-algorithm", parameter, "-out", str(key_path)])
            self._run_ok(
                [
                    "pkey",
                    "-in",
                    str(key_path),
                    "-pubout",
                    "-outform",
                    "DER",
                    "-out",
                    str(public_path),
                ]
            )
            private_pem = key_path.read_bytes()
            public_der = public_path.read_bytes()
        private_raw = self._private_to_raw(private_pem, parameter)
        # Keep the PEM private key when this backend cannot rebuild a key from
        # the raw seed; otherwise the returned pair could not be used for a
        # later decapsulation or signature.
        if private_raw is not None and _private_class(parameter) is None:
            private_raw = None
        public_raw = self._public_to_raw(public_der, parameter)
        if private_raw is not None and public_raw is not None:
            encoding = "raw"
        elif private_raw is not None or public_raw is not None:
            encoding = "mixed"
        else:
            encoding = "pem"
        return KeyPair(
            algorithm=family,
            parameter_set=parameter,
            public_key=public_raw if public_raw is not None else public_der,
            private_key=private_raw if private_raw is not None else private_pem,
            encoding=encoding,
        )

    def keygen_from_seed(self, algorithm: str, parameter_set: str, seed: bytes) -> KeyPair:
        raise UnsupportedCapability(
            "the OpenSSL CLI provider does not expose deterministic key generation"
        )

    def _write_private(
        self, path: Path, algorithm: str, parameter_set: str, private_key: bytes
    ) -> None:
        if private_key.startswith(b"-----BEGIN"):
            path.write_bytes(private_key)
            return
        from cryptography.hazmat.primitives import serialization

        family = canonical_algorithm(algorithm)
        if family == "ML-KEM":
            from cryptography.hazmat.primitives.asymmetric import mlkem

            cls = getattr(
                mlkem,
                f"MLKEM{canonical_parameter_set(parameter_set).split('-')[-1]}PrivateKey",
                None,
            )
            if cls is None:
                raise UnsupportedCapability(
                    f"the local cryptography build does not expose {parameter_set} private keys"
                )
        elif family == "ML-DSA":
            from cryptography.hazmat.primitives.asymmetric import mldsa

            cls = getattr(
                mldsa,
                f"MLDSA{canonical_parameter_set(parameter_set).split('-')[-1]}PrivateKey",
                None,
            )
            if cls is None:
                raise UnsupportedCapability(
                    f"the local cryptography build does not expose {parameter_set} private keys"
                )
        else:
            raise UnsupportedCapability(
                "raw private keys for this algorithm cannot be converted by the OpenSSL provider"
            )
        try:
            key = cls.from_seed_bytes(private_key)
        except (ValueError, TypeError) as exc:
            raise UnsupportedCapability(
                f"cannot import raw {parameter_set} private key: {exc}"
            ) from exc
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    def _write_public(
        self, path: Path, algorithm: str, parameter_set: str, public_key: bytes
    ) -> None:
        parameter = canonical_parameter_set(parameter_set)
        if len(public_key) == _public_size(parameter):
            path.write_bytes(_raw_to_spki(public_key, parameter))
            return
        if public_key.startswith((b"-----BEGIN", b"\x30")):
            path.write_bytes(public_key)
            return
        from cryptography.hazmat.primitives import serialization

        family = canonical_algorithm(algorithm)
        if family == "ML-KEM":
            from cryptography.hazmat.primitives.asymmetric import mlkem

            cls = getattr(
                mlkem,
                f"MLKEM{canonical_parameter_set(parameter_set).split('-')[-1]}PublicKey",
                None,
            )
            if cls is None:
                raise UnsupportedCapability(
                    f"the local cryptography build does not expose {parameter_set} public keys"
                )
        elif family == "ML-DSA":
            from cryptography.hazmat.primitives.asymmetric import mldsa

            cls = getattr(
                mldsa,
                f"MLDSA{canonical_parameter_set(parameter_set).split('-')[-1]}PublicKey",
                None,
            )
            if cls is None:
                raise UnsupportedCapability(
                    f"the local cryptography build does not expose {parameter_set} public keys"
                )
        else:
            raise UnsupportedCapability(
                "raw public keys for this algorithm cannot be converted by the OpenSSL provider"
            )
        try:
            key = cls.from_public_bytes(public_key)
        except (ValueError, TypeError) as exc:
            raise UnsupportedCapability(
                f"cannot import raw {parameter_set} public key: {exc}"
            ) from exc
        path.write_bytes(
            key.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    def encapsulate(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bytes, bytes]:
        self._require_binary()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.ENCAPSULATE)
        with secure_tempdir() as directory:
            public_path = directory / "pub.der"
            ciphertext_path = directory / "ct.bin"
            secret_path = directory / "ss.bin"
            self._write_public(public_path, family, parameter, public_key)
            self._run_ok(
                [
                    "pkeyutl",
                    "-encap",
                    "-inkey",
                    str(public_path),
                    "-pubin",
                    "-out",
                    str(ciphertext_path),
                    "-secret",
                    str(secret_path),
                ]
            )
            return secret_path.read_bytes(), ciphertext_path.read_bytes()

    def decapsulate(
        self, algorithm: str, parameter_set: str, private_key: bytes, ciphertext: bytes
    ) -> bytes:
        self._require_binary()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.DECAPSULATE)
        expected = _KEM_SIZES.get(parameter, (None, None, None))[2]
        if expected is not None and len(ciphertext) != expected:
            raise ValueError(
                f"{parameter} ciphertext must be {expected} bytes, got {len(ciphertext)}"
            )
        with secure_tempdir() as directory:
            private_path = directory / "key.pem"
            ciphertext_path = directory / "ct.bin"
            secret_path = directory / "ss.bin"
            self._write_private(private_path, family, parameter, private_key)
            ciphertext_path.write_bytes(ciphertext)
            self._run_ok(
                [
                    "pkeyutl",
                    "-decap",
                    "-inkey",
                    str(private_path),
                    "-in",
                    str(ciphertext_path),
                    "-secret",
                    str(secret_path),
                ]
            )
            return secret_path.read_bytes()

    def _sign_verify_command(
        self, operation: str, key_path: Path, data_path: Path, output_path: Path
    ) -> list[str]:
        if operation == "sign":
            return [
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(key_path),
                "-in",
                str(data_path),
                "-out",
                str(output_path),
            ]
        return [
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(key_path),
            "-rawin",
            "-in",
            str(data_path),
            "-sigfile",
            str(output_path),
        ]

    def sign(
        self,
        algorithm: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes | None = None,
    ) -> bytes:
        self._require_binary()
        if context:
            raise UnsupportedCapability(
                "the OpenSSL CLI provider does not support ML-DSA context strings"
            )
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.SIGN)
        if not message:
            raise UnsupportedCapability("the OpenSSL CLI cannot sign an empty message with -rawin")
        with secure_tempdir() as directory:
            private_path = directory / "key.pem"
            message_path = directory / "message.bin"
            signature_path = directory / "signature.bin"
            self._write_private(private_path, family, parameter, private_key)
            message_path.write_bytes(message)
            result = self._run(
                self._sign_verify_command("sign", private_path, message_path, signature_path)
            )
            if result.returncode != 0:
                fallback = [
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    str(private_path),
                    "-in",
                    str(message_path),
                    "-out",
                    str(signature_path),
                ]
                self._run_ok(fallback)
            return signature_path.read_bytes()

    def verify(
        self,
        algorithm: str,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
        *,
        context: bytes | None = None,
    ) -> bool:
        self._require_binary()
        if context:
            raise UnsupportedCapability(
                "the OpenSSL CLI provider does not support ML-DSA context strings"
            )
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.VERIFY)
        if not message:
            raise UnsupportedCapability(
                "the OpenSSL CLI cannot verify an empty message with -rawin"
            )
        with secure_tempdir() as directory:
            public_path = directory / "pub.der"
            message_path = directory / "message.bin"
            signature_path = directory / "signature.bin"
            self._write_public(public_path, family, parameter, public_key)
            message_path.write_bytes(message)
            signature_path.write_bytes(signature)
            result = self._run(
                self._sign_verify_command("verify", public_path, message_path, signature_path)
            )
            if result.returncode == 0:
                return True
            fallback = self._run(
                [
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(public_path),
                    "-in",
                    str(message_path),
                    "-sigfile",
                    str(signature_path),
                ]
            )
            return fallback.returncode == 0

    def supports_context(self, algorithm: str, parameter_set: str) -> bool:
        return False
