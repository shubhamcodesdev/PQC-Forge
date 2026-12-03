"""Provider discovery, registration, and dynamic capability probing."""

from __future__ import annotations

from importlib import metadata
from typing import Any, NoReturn

from ..config import ForgeConfig, ProvidersConfig
from ..errors import ProviderUnavailable
from ..logging import get_logger
from ..models import Capability, Operation, ProviderInfo
from ..util.platform import utc_now_iso
from .base import KeyPair, Provider

log = get_logger("providers.registry")


class FailedProvider(Provider):
    """Placeholder for a provider that could not be constructed or loaded."""

    def __init__(self, name: str, error: str) -> None:
        self.name = name
        self._error = error
        self._info = ProviderInfo(
            name=name,
            version="unavailable",
            available=False,
            error=error,
            probed_at=utc_now_iso(),
        )

    def probe(self) -> ProviderInfo:
        return self._info

    def capabilities(self) -> list[Capability]:
        return []

    def _fail(self) -> NoReturn:
        raise ProviderUnavailable(f"provider {self.name!r} is unavailable: {self._error}")

    def keygen(self, algorithm: str, parameter_set: str) -> KeyPair:
        self._fail()

    def encapsulate(
        self, algorithm: str, parameter_set: str, public_key: bytes
    ) -> tuple[bytes, bytes]:
        self._fail()

    def decapsulate(
        self, algorithm: str, parameter_set: str, private_key: bytes, ciphertext: bytes
    ) -> bytes:
        self._fail()

    def sign(
        self,
        algorithm: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes | None = None,
    ) -> bytes:
        self._fail()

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
        self._fail()


class ProviderRegistry:
    """Holds provider instances and exposes capability-based selection."""

    def __init__(self, config: ForgeConfig) -> None:
        self._config = config
        self._providers: dict[str, Provider] = {}
        self._discover()

    def _discover(self) -> None:
        providers_config = self._config.providers
        factories: dict[str, Any] = {}
        if "cryptography" in providers_config.enabled:
            from .cryptography_provider import CryptographyProvider

            factories["cryptography"] = CryptographyProvider
        if "openssl" in providers_config.enabled:
            from .openssl_provider import OpenSSLCLIProvider

            factories["openssl"] = lambda: OpenSSLCLIProvider(
                openssl_path=providers_config.openssl_path,
                timeout_seconds=providers_config.probe_timeout_seconds,
            )
        if "liboqs" in providers_config.enabled:
            from .liboqs_provider import LibOQSProvider

            factories["liboqs"] = lambda: LibOQSProvider(
                liboqs_path=providers_config.liboqs_path,
                timeout_seconds=providers_config.probe_timeout_seconds,
            )

        for name, factory in factories.items():
            try:
                provider = factory()
            except Exception as exc:
                log.debug("provider %s failed to construct: %s", name, exc)
                self._providers[name] = FailedProvider(name, f"construction failed: {exc}")
            else:
                self._providers[name] = provider

        if providers_config.load_entry_points:
            self._load_entry_points()

    def _load_entry_points(self) -> None:
        entry_points = metadata.entry_points(group="pqc_forge.providers")
        for entry_point in entry_points:
            name = entry_point.name
            if name in self._providers:
                log.warning("skipping duplicate provider entry point %r", name)
                continue
            try:
                provider = entry_point.load()()
                if not isinstance(provider, Provider):
                    raise TypeError("entry point did not return a Provider instance")
                provider.name = name
            except Exception as exc:
                self._providers[name] = FailedProvider(name, f"plugin load failed: {exc}")
            else:
                self._providers[name] = provider

    def register(self, provider: Provider) -> None:
        """Register or replace a provider (used by tests and plugins)."""
        self._providers[provider.name] = provider

    def names(self) -> list[str]:
        return sorted(self._providers)

    def get(self, name: str) -> Provider:
        try:
            return self._providers[name]
        except KeyError as exc:
            raise ProviderUnavailable(
                f"provider {name!r} is not configured; available: {', '.join(self.names()) or 'none'}"
            ) from exc

    def providers(self) -> list[Provider]:
        return [self._providers[name] for name in self.names()]

    def probe_all(self) -> list[ProviderInfo]:
        infos: list[ProviderInfo] = []
        for provider in self.providers():
            try:
                infos.append(provider.probe())
            except Exception as exc:
                infos.append(
                    ProviderInfo(
                        name=provider.name,
                        version="unknown",
                        available=False,
                        error=f"probe failed: {type(exc).__name__}: {exc}",
                        probed_at=utc_now_iso(),
                    )
                )
        return infos

    def available(self) -> list[Provider]:
        return [provider for provider in self.providers() if provider.probe().available]

    def supporting(
        self, algorithm: str, parameter_set: str, operation: Operation
    ) -> list[Provider]:
        return [
            provider
            for provider in self.available()
            if provider.supports(algorithm, parameter_set, operation)
        ]

    def close(self) -> None:
        for provider in self._providers.values():
            try:
                provider.close()
            except Exception as exc:
                log.debug("provider %s close failed: %s", provider.name, exc)


def build_registry(config: ForgeConfig) -> ProviderRegistry:
    """Construct a registry from configuration."""
    return ProviderRegistry(config)


def enabled_providers(config: ForgeConfig) -> list[str]:
    return list(ProvidersConfig.model_validate(config.providers).enabled)
