"""Provider backed by the ``cryptography`` package (Rust/OpenSSL backend).

This provider performs a real round-trip probe for every parameter set. It
never assumes an algorithm is present based on a version number. Private keys
are handled in their seed representation and are never serialized by this
module.
"""

from __future__ import annotations

from typing import Any

from ..errors import ProviderUnavailable, UnsupportedCapability
from ..logging import get_logger
from ..models import AlgorithmFamily, Capability, Operation, ProviderInfo
from ..util.platform import utc_now_iso
from .base import KeyPair, Provider, canonical_algorithm, canonical_parameter_set

log = get_logger("providers.cryptography")


class CryptographyProvider(Provider):
    """ML-KEM and ML-DSA via ``cryptography``'s OpenSSL-backed bindings."""

    name = "cryptography"

    def __init__(self) -> None:
        self._info: ProviderInfo | None = None
        self._import_error: str | None = None
        self._cryptography: Any | None = None
        self._mlkem: Any | None = None
        self._mldsa: Any | None = None
        try:
            import cryptography
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

            self._cryptography = cryptography
            self._mlkem = mlkem
            self._mldsa = mldsa
        except ImportError as exc:  # pragma: no cover - dependency is required
            self._cryptography = None
            self._mlkem = None
            self._mldsa = None
            self._import_error = f"cryptography is not importable: {exc}"

    # -- Capability probing --------------------------------------------
    def _kem_specs(self) -> dict[str, tuple[Any, Any, int, int]]:
        if self._mlkem is None:
            return {}
        specs: dict[str, tuple[Any, Any, int, int]] = {}
        for parameter_set, class_name, public_name, pk_bytes, ct_bytes in (
            ("ML-KEM-512", "MLKEM512PrivateKey", "MLKEM512PublicKey", 800, 768),
            ("ML-KEM-768", "MLKEM768PrivateKey", "MLKEM768PublicKey", 1184, 1088),
            ("ML-KEM-1024", "MLKEM1024PrivateKey", "MLKEM1024PublicKey", 1568, 1568),
        ):
            cls = getattr(self._mlkem, class_name, None)
            public_cls = getattr(self._mlkem, public_name, None)
            if cls is not None and public_cls is not None:
                specs[parameter_set] = (cls, public_cls, pk_bytes, ct_bytes)
        return specs

    def _dsa_specs(self) -> dict[str, tuple[Any, Any, int, int]]:
        if self._mldsa is None:
            return {}
        specs: dict[str, tuple[Any, Any, int, int]] = {}
        for parameter_set, class_name, public_name, pk_bytes, sig_bytes in (
            ("ML-DSA-44", "MLDSA44PrivateKey", "MLDSA44PublicKey", 1312, 2420),
            ("ML-DSA-65", "MLDSA65PrivateKey", "MLDSA65PublicKey", 1952, 3309),
            ("ML-DSA-87", "MLDSA87PrivateKey", "MLDSA87PublicKey", 2592, 4627),
        ):
            cls = getattr(self._mldsa, class_name, None)
            public_cls = getattr(self._mldsa, public_name, None)
            if cls is not None and public_cls is not None:
                specs[parameter_set] = (cls, public_cls, pk_bytes, sig_bytes)
        return specs

    def _build_info(self) -> dict[str, str]:
        info: dict[str, str] = {}
        try:
            from cryptography.hazmat.backends.openssl.backend import backend

            info["backend"] = backend.name
            info["openssl"] = backend.openssl_version_text()
        except Exception:  # pragma: no cover - backend metadata is best effort
            info["backend"] = "unknown"
        if self._cryptography is not None:
            info["package"] = f"cryptography {self._cryptography.__version__}"
        return info

    def probe(self) -> ProviderInfo:
        if self._info is not None:
            return self._info
        if self._cryptography is None:
            self._info = ProviderInfo(
                name=self.name,
                version="unavailable",
                available=False,
                error=self._import_error or "cryptography is unavailable",
                probed_at=utc_now_iso(),
            )
            return self._info

        capabilities: list[Capability] = []
        failures: list[str] = []
        for parameter_set, (cls, public_cls, pk_bytes, ct_bytes) in self._kem_specs().items():
            try:
                private = cls.generate()
                public = private.public_key()
                public_raw = public.public_bytes_raw()
                seed = private.private_bytes_raw()
                shared, ciphertext = public.encapsulate()
                recovered = cls.from_seed_bytes(seed).decapsulate(ciphertext)
                if shared != recovered:
                    raise RuntimeError("encapsulation round-trip mismatch")
                if len(public_raw) != pk_bytes or len(ciphertext) != ct_bytes:
                    raise RuntimeError("unexpected ML-KEM size reported by backend")
                public_cls.from_public_bytes(public_raw)
                capabilities.append(
                    Capability(
                        algorithm="ML-KEM",
                        family=AlgorithmFamily.ML_KEM,
                        parameter_set=parameter_set,
                        operations=[
                            Operation.KEYGEN,
                            Operation.ENCAPSULATE,
                            Operation.DECAPSULATE,
                        ],
                        public_key_bytes=pk_bytes,
                        private_key_bytes=len(seed),
                        ciphertext_bytes=ct_bytes,
                        seed_bytes=len(seed),
                        notes="private key is exposed in FIPS 203 seed form",
                    )
                )
            except Exception as exc:
                failures.append(f"{parameter_set}: {type(exc).__name__}: {exc}")

        for parameter_set, (cls, public_cls, pk_bytes, sig_bytes) in self._dsa_specs().items():
            try:
                private = cls.generate()
                public = private.public_key()
                public_raw = public.public_bytes_raw()
                seed = private.private_bytes_raw()
                message = b"pqc-forge capability probe"
                context = b"pqc-forge"
                signature = cls.from_seed_bytes(seed).sign(message, context)
                public.verify(signature, message, context)
                public_cls.from_public_bytes(public_raw)
                if len(public_raw) != pk_bytes or len(signature) != sig_bytes:
                    raise RuntimeError("unexpected ML-DSA size reported by backend")
                capabilities.append(
                    Capability(
                        algorithm="ML-DSA",
                        family=AlgorithmFamily.ML_DSA,
                        parameter_set=parameter_set,
                        operations=[
                            Operation.KEYGEN,
                            Operation.SIGN,
                            Operation.VERIFY,
                        ],
                        public_key_bytes=pk_bytes,
                        private_key_bytes=len(seed),
                        signature_bytes=sig_bytes,
                        seed_bytes=len(seed),
                        notes="private key is exposed in seed form; context strings supported",
                    )
                )
            except Exception as exc:
                failures.append(f"{parameter_set}: {type(exc).__name__}: {exc}")

        available = bool(capabilities)
        error = None
        if not available:
            error = "; ".join(failures) or "no ML-KEM or ML-DSA parameter sets are supported"
        self._info = ProviderInfo(
            name=self.name,
            version=self._cryptography.__version__,
            available=available,
            build_info=self._build_info(),
            capabilities=capabilities,
            error=error,
            probed_at=utc_now_iso(),
        )
        if failures:
            log.debug("cryptography provider partial probe failures: %s", "; ".join(failures))
        return self._info

    def capabilities(self) -> list[Capability]:
        return self.probe().capabilities

    # -- Helpers --------------------------------------------------------
    def _kem_classes(self, parameter_set: str) -> tuple[Any, Any]:
        specs = self._kem_specs()
        if parameter_set not in specs:
            raise UnsupportedCapability(
                f"provider {self.name!r} does not expose {parameter_set}; "
                "this build of cryptography may not implement it"
            )
        private_cls, public_cls, _, _ = specs[parameter_set]
        return private_cls, public_cls

    def _dsa_classes(self, parameter_set: str) -> tuple[Any, Any]:
        specs = self._dsa_specs()
        if parameter_set not in specs:
            raise UnsupportedCapability(f"provider {self.name!r} does not expose {parameter_set}")
        private_cls, public_cls, _, _ = specs[parameter_set]
        return private_cls, public_cls

    def _dispatch(self, algorithm: str, parameter_set: str) -> tuple[str, Any, Any]:
        family = canonical_algorithm(algorithm)
        parameter = canonical_parameter_set(parameter_set)
        if family == "ML-KEM":
            private_cls, public_cls = self._kem_classes(parameter)
            return family, private_cls, public_cls
        if family == "ML-DSA":
            private_cls, public_cls = self._dsa_classes(parameter)
            return family, private_cls, public_cls
        raise UnsupportedCapability(f"provider {self.name!r} does not support {family}")

    # -- Operations -----------------------------------------------------
    def keygen(self, algorithm: str, parameter_set: str) -> KeyPair:
        family, cls, _ = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.KEYGEN)
        private = cls.generate()
        return KeyPair(
            algorithm=family,
            parameter_set=canonical_parameter_set(parameter_set),
            public_key=private.public_key().public_bytes_raw(),
            private_key=private.private_bytes_raw(),
        )

    def keygen_from_seed(self, algorithm: str, parameter_set: str, seed: bytes) -> KeyPair:
        family, cls, _ = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.KEYGEN)
        try:
            private = cls.from_seed_bytes(seed)
        except ValueError as exc:
            raise UnsupportedCapability(
                f"invalid {family} seed length: {len(seed)} bytes ({exc})"
            ) from exc
        return KeyPair(
            algorithm=family,
            parameter_set=canonical_parameter_set(parameter_set),
            public_key=private.public_key().public_bytes_raw(),
            private_key=private.private_bytes_raw(),
        )

    def encapsulate(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bytes, bytes]:
        family, _, public_cls = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.ENCAPSULATE)
        try:
            public = public_cls.from_public_bytes(public_key)
        except ValueError as exc:
            raise UnsupportedCapability(f"invalid ML-KEM public key: {exc}") from exc
        shared, ciphertext = public.encapsulate()
        return shared, ciphertext

    def decapsulate(
        self, algorithm: str, parameter_set: str, private_key: bytes, ciphertext: bytes
    ) -> bytes:
        family, cls, _ = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.DECAPSULATE)
        try:
            private = cls.from_seed_bytes(private_key)
        except ValueError as exc:
            raise UnsupportedCapability(f"invalid ML-KEM private seed: {exc}") from exc
        return bytes(private.decapsulate(ciphertext))

    def sign(
        self,
        algorithm: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes | None = None,
    ) -> bytes:
        family, cls, _ = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.SIGN)
        try:
            private = cls.from_seed_bytes(private_key)
        except ValueError as exc:
            raise UnsupportedCapability(f"invalid ML-DSA private seed: {exc}") from exc
        return bytes(private.sign(message, context))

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
        from cryptography.exceptions import InvalidSignature

        family, _, public_cls = self._dispatch(algorithm, parameter_set)
        self.require(family, parameter_set, Operation.VERIFY)
        try:
            public = public_cls.from_public_bytes(public_key)
            public.verify(signature, message, context)
        except (InvalidSignature, ValueError):
            return False
        return True

    def validate_public_key(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bool, str]:
        try:
            _, _, public_cls = self._dispatch(algorithm, parameter_set)
            public_cls.from_public_bytes(public_key)
        except (UnsupportedCapability, ValueError) as exc:
            return False, str(exc)
        return True, ""

    def validate_private_key(
        self, algorithm: str, parameter_set: str, private_key: bytes
    ) -> tuple[bool, str]:
        try:
            _, cls, _ = self._dispatch(algorithm, parameter_set)
            cls.from_seed_bytes(private_key)
        except (UnsupportedCapability, ValueError) as exc:
            return False, str(exc)
        return True, ""

    def supports_context(self, algorithm: str, parameter_set: str) -> bool:
        return canonical_algorithm(algorithm) == "ML-DSA"

    def require_available(self) -> None:
        if not self.probe().available:
            raise ProviderUnavailable(
                f"provider {self.name!r} is unavailable: {self.probe().error}"
            )
