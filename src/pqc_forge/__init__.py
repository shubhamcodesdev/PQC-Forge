"""PQC-Forge: Post-Quantum Cryptography Engineering & Assurance Platform."""

from __future__ import annotations

from importlib import metadata

__all__ = ["TOOL_NAME", "__version__"]

TOOL_NAME = "pqc-forge"

try:  # pragma: no cover - exercised implicitly by packaging
    __version__ = metadata.version("pqc-forge")
except metadata.PackageNotFoundError:  # pragma: no cover
    __version__ = "0.1.0"
