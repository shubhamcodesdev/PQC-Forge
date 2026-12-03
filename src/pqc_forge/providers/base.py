"""Provider abstraction layer.

Providers isolate all algorithm-specific and library-specific code. The core
never imports a cryptographic backend directly; it only depends on this
interface. Capabilities are discovered dynamically, never inferred from a
version string.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from ..errors import UnsupportedCapability
from ..models import AlgorithmFamily, Capability, Operation, ProviderInfo

ALGORITHM_ALIASES: dict[str, str] = {
    "ml-kem": "ML-KEM",
    "mlkem": "ML-KEM",
    "kyber": "ML-KEM",
    "kyber512": "ML-KEM",
    "kyber768": "ML-KEM",
    "kyber1024": "ML-KEM",
    "ml-kem-512": "ML-KEM",
    "ml-kem-768": "ML-KEM",
    "ml-kem-1024": "ML-KEM",
    "ml-dsa": "ML-DSA",
    "mldsa": "ML-DSA",
    "dilithium": "ML-DSA",
    "ml-dsa-44": "ML-DSA",
    "ml-dsa-65": "ML-DSA",
    "ml-dsa-87": "ML-DSA",
    "slh-dsa": "SLH-DSA",
    "slhdsa": "SLH-DSA",
    "sphincs+": "SLH-DSA",
    "sphincs": "SLH-DSA",
}

ALGORITHM_FAMILIES: dict[str, AlgorithmFamily] = {
    "ML-KEM": AlgorithmFamily.ML_KEM,
    "ML-DSA": AlgorithmFamily.ML_DSA,
    "SLH-DSA": AlgorithmFamily.SLH_DSA,
}

# FIPS 203/204/205 parameter sets. Kept here for validation and reporting; the
# authoritative availability decision still comes from provider probing.
ML_KEM_PARAMETER_SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
ML_DSA_PARAMETER_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLH_DSA_PARAMETER_SETS = (
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
)

ALL_PARAMETER_SETS: dict[str, tuple[str, ...]] = {
    "ML-KEM": ML_KEM_PARAMETER_SETS,
    "ML-DSA": ML_DSA_PARAMETER_SETS,
    "SLH-DSA": SLH_DSA_PARAMETER_SETS,
}


def _normalize_parameter_text(value: str) -> str:
    normalized = value.strip().upper().replace("_", "-").replace(" ", "-")
    normalized = normalized.replace("MLKEM", "ML-KEM").replace("MLDSA", "ML-DSA")
    normalized = normalized.replace("SLHDSA", "SLH-DSA").replace("SLH-DSASHA", "SLH-DSA-SHA")
    # FIPS 205 parameter-set names use a lowercase s/f suffix.
    if len(normalized) >= 2 and normalized[-2].isdigit() and normalized[-1] in {"S", "F"}:
        normalized = normalized[:-1] + normalized[-1].lower()
    return normalized


def canonical_algorithm(value: str) -> str:
    """Normalize an algorithm name, raising on unknown values."""
    key = value.strip().lower()
    if key in ALGORITHM_ALIASES:
        return ALGORITHM_ALIASES[key]
    # Accept common separator variants such as ``ml_kem`` or ``ML.KEM``.
    compact = re.sub(r"[^a-z0-9+]", "", key)
    for alias, family in ALGORITHM_ALIASES.items():
        if re.sub(r"[^a-z0-9+]", "", alias) == compact:
            return family
    # Accept a parameter set as the algorithm selector.
    normalized = _normalize_parameter_text(value)
    for family, parameter_sets in ALL_PARAMETER_SETS.items():
        if normalized in parameter_sets:
            return family
    raise UnsupportedCapability(f"unknown algorithm: {value}")


def canonical_parameter_set(value: str) -> str:
    """Normalize a parameter-set identifier (for example ``ml_kem_768``)."""
    normalized = _normalize_parameter_text(value)
    for parameter_sets in ALL_PARAMETER_SETS.values():
        if normalized in parameter_sets:
            return normalized
    raise UnsupportedCapability(f"unknown parameter set: {value}")


def parameter_sets_for(algorithm: str) -> tuple[str, ...]:
    family = canonical_algorithm(algorithm)
    return ALL_PARAMETER_SETS[family]


def family_for(algorithm: str) -> AlgorithmFamily:
    return ALGORITHM_FAMILIES[canonical_algorithm(algorithm)]


@dataclass(slots=True)
class KeyPair:
    """Opaque key material returned by a provider.

    ``private_key`` is raw seed or private-key bytes. It must never be logged,
    serialized into reports, or written outside a secure temporary directory.
    """

    algorithm: str
    parameter_set: str
    public_key: bytes
    private_key: bytes | None = field(default=None, repr=False)
    encoding: str = "raw"

    def __repr__(self) -> str:
        private = "<redacted>" if self.private_key is not None else "None"
        return (
            f"KeyPair(algorithm={self.algorithm!r}, parameter_set={self.parameter_set!r}, "
            f"public_key=<{len(self.public_key)} bytes>, private_key={private})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class Provider(ABC):
    """Stable interface implemented by every cryptographic provider."""

    name: str

    @abstractmethod
    def probe(self) -> ProviderInfo:
        """Dynamically probe the provider and return its real capabilities."""

    @abstractmethod
    def capabilities(self) -> list[Capability]:
        """Return the most recent capability probe results."""

    def info(self) -> ProviderInfo:
        """Return full provider metadata, including failures."""
        return self.probe()

    def get_capability(self, algorithm: str, parameter_set: str) -> Capability | None:
        """Return a capability matching a normalized algorithm and parameter set."""
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        for capability in self.capabilities():
            if capability.algorithm == family and capability.parameter_set == parameter:
                return capability
        return None

    def supports(self, algorithm: str, parameter_set: str, operation: Operation) -> bool:
        capability = self.get_capability(algorithm, parameter_set)
        return capability is not None and operation in capability.operations

    def require(self, algorithm: str, parameter_set: str, operation: Operation) -> Capability:
        """Return a capability or raise a precise unsupported-capability error."""
        capability = self.get_capability(algorithm, parameter_set)
        if capability is None:
            raise UnsupportedCapability(
                f"provider {self.name!r} does not support {algorithm} {parameter_set}"
            )
        if operation not in capability.operations:
            raise UnsupportedCapability(
                f"provider {self.name!r} does not support {operation.value} for "
                f"{algorithm} {parameter_set}"
            )
        return capability

    # -- Operations -----------------------------------------------------
    @abstractmethod
    def keygen(self, algorithm: str, parameter_set: str) -> KeyPair:
        """Generate a fresh key pair."""

    def keygen_from_seed(self, algorithm: str, parameter_set: str, seed: bytes) -> KeyPair:
        """Derive a key pair deterministically from ``seed`` when supported."""
        raise UnsupportedCapability(
            f"provider {self.name!r} does not support deterministic key generation"
        )

    @abstractmethod
    def encapsulate(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bytes, bytes]:
        """Return ``(shared_secret, ciphertext)``."""

    @abstractmethod
    def decapsulate(
        self, algorithm: str, parameter_set: str, private_key: bytes, ciphertext: bytes
    ) -> bytes:
        """Return the shared secret or raise on invalid input."""

    @abstractmethod
    def sign(
        self,
        algorithm: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes | None = None,
    ) -> bytes:
        """Return a signature over ``message``."""

    @abstractmethod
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
        """Return true when the signature is valid; never raise for invalid signatures."""

    def validate_public_key(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bool, str]:
        """Validate public-key encoding. Providers override with structural checks."""
        capability = self.get_capability(algorithm, parameter_set)
        if capability is None:
            return False, "unsupported parameter set"
        if (
            capability.public_key_bytes is not None
            and len(public_key) != capability.public_key_bytes
        ):
            return (
                False,
                f"expected {capability.public_key_bytes} bytes, received {len(public_key)}",
            )
        return True, ""

    def validate_private_key(
        self, algorithm: str, parameter_set: str, private_key: bytes
    ) -> tuple[bool, str]:
        """Validate private-key encoding. Providers override with structural checks."""
        capability = self.get_capability(algorithm, parameter_set)
        if capability is None:
            return False, "unsupported parameter set"
        if (
            capability.private_key_bytes is not None
            and len(private_key) != capability.private_key_bytes
        ):
            return (
                False,
                f"expected {capability.private_key_bytes} bytes, received {len(private_key)}",
            )
        return True, ""

    def supports_context(self, algorithm: str, parameter_set: str) -> bool:
        """Return true when the provider supports ML-DSA context strings."""
        return False

    def close(self) -> None:
        """Release provider resources. Default is a no-op."""

    def metadata(self) -> dict[str, Any]:
        """Return non-sensitive metadata for reports."""
        info = self.probe()
        return {
            "name": info.name,
            "version": info.version,
            "available": info.available,
            "build_info": info.build_info,
            "error": info.error,
            "capabilities": [
                capability.model_dump(mode="json") for capability in info.capabilities
            ],
        }
