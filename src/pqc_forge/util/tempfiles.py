"""Secure temporary directory handling."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def secure_tempdir(prefix: str = "pqc-forge-") -> Iterator[Path]:
    """Create a private temporary directory and remove it afterwards.

    The directory is created with user-only permissions where the platform
    supports it. Cleanup failures are intentionally silent: temporary data is
    non-authoritative and must never contain long-lived secrets.
    """
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        with contextlib.suppress(OSError):  # pragma: no cover - Windows may ignore POSIX modes
            os.chmod(path, 0o700)
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
