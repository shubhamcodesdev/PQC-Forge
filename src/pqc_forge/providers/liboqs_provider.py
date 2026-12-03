"""Optional provider backed by liboqs-python.

liboqs is a research and testing library. It is not a validated cryptographic
module. This provider only advertises mechanisms that pass a local round-trip
probe. It is intentionally optional and never required for the core platform.
"""

from __future__ import annotations

from typing import Any

from ..errors import ProviderUnavailable, UnsupportedCapability
from ..logging import get_logger
from ..models import AlgorithmFamily, Capability, Operation, ProviderInfo
from ..util.platform import utc_now_iso
from .base import (
    ML_DSA_PARAMETER_SETS,
    ML_KEM_PARAMETER_SETS,
    KeyPair,
    Provider,
    canonical_algorithm,
    canonical_parameter_set,
)

log = get_logger("providers.liboqs")

_KEM_SIZES: dict[str, tuple[int, int, int]] = {
    "ML-KEM-512": (800, 1632, 768),
    "ML-KEM-768": (1184, 2400, 1088),
    "ML-KEM-1024": (1568, 3168, 1568),
}
_DSA_SIZES: dict[str, tuple[int, int, int]] = {
    "ML-DSA-44": (1312, 2560, 2420),
    "ML-DSA-65": (1952, 4032, 3309),
    "ML-DSA-87": (2592, 4896, 4627),
}


class LibOQSProvider(Provider):
    """Dynamic liboqs provider using the ``oqs`` Python bindings."""

    name = "liboqs"

    def __init__(self, *, liboqs_path: str | None = None, timeout_seconds: float = 10.0) -> None:
        del liboqs_path, timeout_seconds  # liboqs-python has no path/timeout knob
        self._oqs: Any = None
        self._import_error: str | None = None
        self._info: ProviderInfo | None = None
        try:
            import oqs

            self._oqs = oqs
        except ImportError as exc:
            self._import_error = f"liboqs-python is not installed: {exc}"

    def _mechanisms(self, kind: str) -> list[str]:
        if self._oqs is None:
            return []
        try:
            if kind == "kem":
                return list(self._oqs.get_enabled_kem_mechanisms())
            return list(self._oqs.get_enabled_sig_mechanisms())
        except Exception as exc:
            log.debug("liboqs mechanism enumeration failed: %s", exc)
            return []

    def _probe_kem(self, mechanism: str) -> Capability | None:
        try:
            with self._oqs.KeyEncapsulation(mechanism) as kem:
                public = kem.generate_keypair()
                secret = kem.export_secret_key()
                ciphertext, shared = kem.encap_secret(public)
            with self._oqs.KeyEncapsulation(mechanism, secret_key=secret) as kem:
                recovered = kem.decap_secret(ciphertext)
            if shared != recovered:
                return None
        except Exception as exc:
            log.debug("liboqs KEM probe failed for %s: %s", mechanism, exc)
            return None
        pk_bytes, sk_bytes, ct_bytes = _KEM_SIZES.get(mechanism, (None, None, None))
        return Capability(
            algorithm="ML-KEM",
            family=AlgorithmFamily.ML_KEM,
            parameter_set=mechanism,
            operations=[Operation.KEYGEN, Operation.ENCAPSULATE, Operation.DECAPSULATE],
            public_key_bytes=pk_bytes,
            private_key_bytes=sk_bytes,
            ciphertext_bytes=ct_bytes,
            notes="liboqs research provider; not a validated cryptographic module",
        )

    def _probe_signature(self, mechanism: str) -> Capability | None:
        try:
            with self._oqs.Signature(mechanism) as signer:
                public = signer.generate_keypair()
                signature = signer.sign(b"pqc-forge liboqs probe")
            with self._oqs.Signature(mechanism) as verifier:
                valid = verifier.verify(b"pqc-forge liboqs probe", signature, public)
            if not valid:
                return None
        except Exception as exc:
            log.debug("liboqs signature probe failed for %s: %s", mechanism, exc)
            return None
        family = (
            AlgorithmFamily.SLH_DSA
            if mechanism.upper().startswith("SLH-DSA")
            else AlgorithmFamily.ML_DSA
        )
        pk_bytes, sk_bytes, sig_bytes = _DSA_SIZES.get(mechanism, (None, None, None))
        return Capability(
            algorithm="SLH-DSA" if family is AlgorithmFamily.SLH_DSA else "ML-DSA",
            family=family,
            parameter_set=mechanism,
            operations=[Operation.KEYGEN, Operation.SIGN, Operation.VERIFY],
            public_key_bytes=pk_bytes,
            private_key_bytes=sk_bytes,
            signature_bytes=sig_bytes,
            notes="liboqs research provider; not a validated cryptographic module",
        )

    def probe(self) -> ProviderInfo:
        if self._info is not None:
            return self._info
        if self._oqs is None:
            self._info = ProviderInfo(
                name=self.name,
                version="unavailable",
                available=False,
                error=self._import_error or "liboqs-python is unavailable",
                probed_at=utc_now_iso(),
            )
            return self._info
        version = getattr(self._oqs, "__version__", "unknown")
        capabilities: list[Capability] = []
        for mechanism in self._mechanisms("kem"):
            if mechanism in ML_KEM_PARAMETER_SETS:
                capability = self._probe_kem(mechanism)
                if capability:
                    capabilities.append(capability)
        for mechanism in self._mechanisms("sig"):
            if mechanism in ML_DSA_PARAMETER_SETS or mechanism.upper().startswith("SLH-DSA"):
                capability = self._probe_signature(mechanism)
                if capability:
                    capabilities.append(capability)
        self._info = ProviderInfo(
            name=self.name,
            version=str(version),
            available=bool(capabilities),
            build_info={
                "mechanisms": str(len(self._mechanisms("kem")) + len(self._mechanisms("sig")))
            },
            capabilities=capabilities,
            error=None if capabilities else "liboqs reported no supported PQC mechanisms",
            probed_at=utc_now_iso(),
        )
        return self._info

    def capabilities(self) -> list[Capability]:
        return self.probe().capabilities

    def _require(self) -> None:
        if self._oqs is None:
            raise ProviderUnavailable(self._import_error or "liboqs-python is unavailable")

    def keygen(self, algorithm: str, parameter_set: str) -> KeyPair:
        self._require()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.KEYGEN)
        if family == "ML-KEM":
            with self._oqs.KeyEncapsulation(parameter) as kem:
                public = kem.generate_keypair()
                secret = kem.export_secret_key()
        else:
            with self._oqs.Signature(parameter) as signer:
                public = signer.generate_keypair()
                secret = signer.export_secret_key()
        return KeyPair(
            algorithm=family,
            parameter_set=parameter,
            public_key=public,
            private_key=secret,
            encoding="raw",
        )

    def keygen_from_seed(self, algorithm: str, parameter_set: str, seed: bytes) -> KeyPair:
        raise UnsupportedCapability(
            "liboqs-python does not expose deterministic seed-based key generation"
        )

    def encapsulate(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bytes, bytes]:
        self._require()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.ENCAPSULATE)
        with self._oqs.KeyEncapsulation(parameter) as kem:
            ciphertext, shared = kem.encap_secret(public_key)
        return shared, ciphertext

    def decapsulate(
        self, algorithm: str, parameter_set: str, private_key: bytes, ciphertext: bytes
    ) -> bytes:
        self._require()
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.DECAPSULATE)
        with self._oqs.KeyEncapsulation(parameter, secret_key=private_key) as kem:
            return bytes(kem.decap_secret(ciphertext))

    def sign(
        self,
        algorithm: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes | None = None,
    ) -> bytes:
        self._require()
        if context:
            raise UnsupportedCapability("liboqs-python provider does not support ML-DSA context")
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.SIGN)
        with self._oqs.Signature(parameter, secret_key=private_key) as signer:
            return bytes(signer.sign(message))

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
        self._require()
        if context:
            return False
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        self.require(family, parameter, Operation.VERIFY)
        with self._oqs.Signature(parameter) as verifier:
            return bool(verifier.verify(message, signature, public_key))
