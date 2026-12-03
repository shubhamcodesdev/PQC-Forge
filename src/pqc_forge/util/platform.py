"""Platform and tool metadata collection."""

from __future__ import annotations

import platform
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from .. import TOOL_NAME, __version__


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    """Stable, non-sensitive execution environment metadata."""

    os: str
    os_release: str
    os_version: str
    architecture: str
    python_version: str
    python_implementation: str
    hostname_hash: str
    cpu_count: int | None
    machine: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _hashed_hostname() -> str:
    import hashlib

    host = platform.node() or "unknown"
    return hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]


def platform_info() -> PlatformInfo:
    """Collect environment metadata without exposing the raw hostname."""
    return PlatformInfo(
        os=platform.system(),
        os_release=platform.release(),
        os_version=platform.version(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        hostname_hash=_hashed_hostname(),
        cpu_count=_cpu_count(),
        machine=platform.machine(),
    )


def _cpu_count() -> int | None:
    try:
        import os

        return os.cpu_count()
    except (NotImplementedError, OSError):  # pragma: no cover
        return None


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return an RFC 3339 UTC timestamp with second precision."""
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def tool_metadata() -> dict[str, str]:
    """Return tool name, version, and Python runtime information."""
    return {
        "name": TOOL_NAME,
        "version": __version__,
        "python": sys.version.split()[0],
    }
