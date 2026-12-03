"""Application lifecycle and shared service context."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..config import ForgeConfig, load_config
from ..errors import ProviderUnavailable, StorageError
from ..logging import configure_logging, get_logger
from ..providers import Provider, ProviderRegistry, build_registry
from ..storage import ResultStore

log = get_logger("core.context")


@dataclass
class AppContext:
    """Shared, lazily initialized services for one CLI invocation."""

    config: ForgeConfig
    registry: ProviderRegistry
    store: ResultStore | None = None

    def provider(self, name: str | None = None) -> Provider:
        """Return the requested provider, or the first available provider."""
        if name:
            return self.registry.get(name)
        available = self.registry.available()
        if not available:
            raise ProviderUnavailable("no cryptographic provider is available")
        return available[0]

    def save(self, report: object) -> str | None:
        """Persist a report when storage is enabled."""
        if self.store is None:
            return None
        return self.store.save_report(report)

    def close(self) -> None:
        if self.store is not None:
            self.store.close()
            self.store = None
        self.registry.close()


def create_context(config: ForgeConfig | None = None) -> AppContext:
    """Create the application context and initialize configured services."""
    active = config or load_config()
    configure_logging(
        level=active.general.log_level,
        json_output=active.general.log_format == "json",
    )
    registry = build_registry(active)
    store: ResultStore | None = None
    if active.storage.enabled:
        try:
            store = ResultStore(active.storage.path)
        except StorageError as exc:
            log.warning("result storage disabled: %s", exc)
    return AppContext(config=active, registry=registry, store=store)


@contextmanager
def application(config: ForgeConfig | None = None) -> Iterator[AppContext]:
    """Context manager that always releases provider and storage resources."""
    context = create_context(config)
    try:
        yield context
    finally:
        context.close()


def config_file_candidates() -> list[Path]:
    """Return the configuration paths searched by :func:`load_config`."""
    import os

    from ..config import CONFIG_ENV_VAR, CONFIG_FILENAME, default_config_dir

    candidates: list[Path] = []
    env = os.environ.get(CONFIG_ENV_VAR)
    if env:
        candidates.append(Path(env).expanduser())
    candidates.append(Path.cwd() / CONFIG_FILENAME)
    candidates.append(Path.cwd() / f".{CONFIG_FILENAME}")
    candidates.append(default_config_dir() / "config.toml")
    return candidates
