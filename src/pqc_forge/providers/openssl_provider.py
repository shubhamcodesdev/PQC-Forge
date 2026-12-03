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
    def _public_to_raw(der: bytes) -> bytes | None:
        from cryptography.hazmat.primitives import serialization

        try:
            key = serialization.load_der_public_key(der)
            raw = getattr(key, "public_bytes_raw", None)
            return bytes(raw()) if raw is not None else None
        except (ValueError, AttributeError):
            return None

    @staticmethod
    def _private_to_raw(pem: bytes) -> bytes | None:
        try:
            key = OpenSSLCLIProvider._load_private(pem)
            raw = getattr(key, "private_bytes_raw", None)
            return bytes(raw()) if raw is not None else None
        except (ValueError, AttributeError):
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
        private_raw = self._private_to_raw(private_pem)
        public_raw = self._public_to_raw(public_der)
        if private_raw is not None and public_raw is not None:
            return KeyPair(
                algorithm=family,
                parameter_set=parameter,
                public_key=public_raw,
                private_key=private_raw,
                encoding="raw",
            )
        return KeyPair(
            algorithm=family,
            parameter_set=parameter,
            public_key=public_der,
            private_key=private_pem,
            encoding="pem",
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
                mlkem, f"MLKEM{canonical_parameter_set(parameter_set).split('-')[-1]}PrivateKey"
            )
        elif family == "ML-DSA":
            from cryptography.hazmat.primitives.asymmetric import mldsa

            cls = getattr(
                mldsa, f"MLDSA{canonical_parameter_set(parameter_set).split('-')[-1]}PrivateKey"
            )
        else:
            raise UnsupportedCapability(
                "raw private keys for this algorithm cannot be converted by the OpenSSL provider"
            )
        key = cls.from_seed_bytes(private_key)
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
        if public_key.startswith((b"-----BEGIN", b"\x30")):
            path.write_bytes(public_key)
            return
        from cryptography.hazmat.primitives import serialization

        family = canonical_algorithm(algorithm)
        if family == "ML-KEM":
            from cryptography.hazmat.primitives.asymmetric import mlkem

            cls = getattr(
                mlkem, f"MLKEM{canonical_parameter_set(parameter_set).split('-')[-1]}PublicKey"
            )
        elif family == "ML-DSA":
            from cryptography.hazmat.primitives.asymmetric import mldsa

            cls = getattr(
                mldsa, f"MLDSA{canonical_parameter_set(parameter_set).split('-')[-1]}PublicKey"
            )
        else:
            raise UnsupportedCapability(
                "raw public keys for this algorithm cannot be converted by the OpenSSL provider"
            )
        key = cls.from_public_bytes(public_key)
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
            return False
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.VERIFY)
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
