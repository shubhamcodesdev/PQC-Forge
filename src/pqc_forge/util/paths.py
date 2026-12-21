"""Safe filesystem traversal and path validation."""

from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ..config import ScanConfig
from ..errors import SecurityRefusal, ValidationError


def resolve_existing(path: str | Path, *, base: Path | None = None) -> Path:
    """Resolve an existing path and refuse symlink escapes.

    Parameters
    ----------
    path:
        User-supplied path.
    base:
        Optional directory that the resolved path must remain inside.
    """
    candidate = Path(path).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValidationError(f"path does not exist or cannot be resolved: {candidate}") from exc
    if base is not None:
        base_resolved = base.expanduser().resolve(strict=True)
        if not is_relative_to(resolved, base_resolved):
            raise SecurityRefusal(f"path escapes allowed root: {candidate}")
    return resolved


def is_relative_to(path: Path, base: Path) -> bool:
    """Return true when ``path`` is inside ``base`` (both should be resolved)."""
    try:
        path.relative_to(base)
    except ValueError:
        return False
    return True


def ensure_directory(path: str | Path, *, create: bool = True) -> Path:
    """Return a validated directory path, optionally creating it."""
    target = Path(path).expanduser()
    if target.exists() and not target.is_dir():
        raise ValidationError(f"not a directory: {target}")
    if create:
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ValidationError(f"cannot create directory {target}: {exc}") from exc
    return target.resolve()


def ensure_file(path: str | Path) -> Path:
    """Return a validated regular file path."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ValidationError(f"file not found: {target}")
    if not target.is_file():
        raise ValidationError(f"not a regular file: {target}")
    return target.resolve()


def is_binary_bytes(sample: bytes) -> bool:
    """Heuristic binary detection based on NUL bytes and control characters."""
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    control = sum(1 for byte in sample if byte < 9 or 13 < byte < 32)
    return control / len(sample) > 0.30


def read_text_limited(path: Path, max_bytes: int) -> str | None:
    """Read at most ``max_bytes`` and return text, or ``None`` for binary files.

    Raises
    ------
    OSError
        If the file cannot be read. Callers decide whether to surface or skip.
    """
    with path.open("rb") as handle:
        sample = handle.read(min(max_bytes + 1, 8192))
        if is_binary_bytes(sample):
            return None
        handle.seek(0)
        data = handle.read(max_bytes)
    return data.decode("utf-8", errors="replace")


def _matches_any(name: str, relative: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(relative, pattern) for pattern in patterns
    )


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """A file skipped by the scanner and the reason."""

    path: str
    reason: str


def iter_scan_files(root: Path, config: ScanConfig) -> Iterator[Path | SkippedFile]:
    """Yield candidate files under ``root`` with safety limits applied.

    Symlinks are skipped unless explicitly enabled. When enabled, symlinks
    whose resolved target escapes ``root`` are skipped and reported.
    """
    root_resolved = root.resolve(strict=True)
    if not root_resolved.is_dir():
        raise ValidationError(f"scan target is not a directory: {root}")
    yielded = 0
    seen_directories: set[str] = set()
    for current_root, dir_names, file_names in os.walk(
        root_resolved, followlinks=config.follow_symlinks
    ):
        current = Path(current_root)
        # Resolve the directory and refuse to revisit it. This bounds symlink
        # cycles when ``follow_symlinks`` is enabled.
        try:
            directory_key = str(current.resolve(strict=True))
        except (OSError, RuntimeError):
            dir_names[:] = []
            yield SkippedFile(str(current), "unresolvable directory")
            continue
        if directory_key in seen_directories:
            dir_names[:] = []
            continue
        seen_directories.add(directory_key)
        # Deterministic order across platforms.
        dir_names.sort()
        file_names.sort()
        filtered_dirs: list[str] = []
        for directory in dir_names:
            full = current / directory
            if directory in config.excluded_dirs:
                continue
            if not config.include_hidden and directory.startswith("."):
                continue
            if full.is_symlink():
                if not config.follow_symlinks:
                    yield SkippedFile(str(full), "symlink directory")
                    continue
                try:
                    resolved = full.resolve(strict=True)
                except (OSError, RuntimeError):
                    yield SkippedFile(str(full), "unresolvable symlink directory")
                    continue
                if not is_relative_to(resolved, root_resolved):
                    yield SkippedFile(str(full), "symlink directory escapes scan root")
                    continue
            filtered_dirs.append(directory)
        dir_names[:] = filtered_dirs

        for file_name in file_names:
            if yielded >= config.max_files:
                yield SkippedFile(str(current), "file count limit reached")
                return
            full = current / file_name
            relative = full.relative_to(root_resolved).as_posix()
            if not config.include_hidden and file_name.startswith("."):
                continue
            if _matches_any(file_name, relative, config.excluded_globs):
                continue
            if full.is_symlink():
                if not config.follow_symlinks:
                    yield SkippedFile(str(full), "symlink file")
                    continue
                try:
                    resolved = full.resolve(strict=True)
                except (OSError, RuntimeError):
                    yield SkippedFile(str(full), "unresolvable symlink file")
                    continue
                if not is_relative_to(resolved, root_resolved):
                    yield SkippedFile(str(full), "symlink file escapes scan root")
                    continue
            try:
                info = full.stat()
            except OSError as exc:
                yield SkippedFile(str(full), f"stat failed: {exc.__class__.__name__}")
                continue
            if not stat.S_ISREG(info.st_mode):
                yield SkippedFile(str(full), "not a regular file")
                continue
            if info.st_size > config.max_file_size_bytes:
                yield SkippedFile(str(full), f"file exceeds size limit ({info.st_size} bytes)")
                continue
            yielded += 1
            yield full


def ensure_safe_output_file(path: Path, *, root: Path) -> Path:
    """Resolve an output path and ensure it stays inside ``root``.

    The file itself does not need to exist. Parent directories are resolved to
    prevent traversal through symlinked directories.
    """
    root_resolved = root.expanduser().resolve(strict=False)
    target = path.expanduser()
    if not target.is_absolute():
        target = root_resolved / target
    parent = target.parent.resolve(strict=False)
    if not is_relative_to(parent, root_resolved):
        raise SecurityRefusal(f"output path escapes output root: {path}")
    if target.is_symlink():
        raise SecurityRefusal(f"refusing to write through symlink: {path}")
    parent.mkdir(parents=True, exist_ok=True)
    return parent / target.name


def ensure_safe_cli_output_file(path: Path, *, relative_root: Path | None = None) -> Path:
    """Validate a CLI ``--output`` path for both relative and absolute targets.

    - Relative paths must stay inside ``relative_root`` (defaulting to CWD).
    - Absolute paths must not target a symlink or traverse any symlinked
      parent directory.
    """
    import os

    expanded = path.expanduser()
    if not expanded.is_absolute():
        return ensure_safe_output_file(expanded, root=relative_root or Path.cwd())

    normalized = Path(os.path.abspath(str(expanded)))
    if normalized.is_symlink():
        raise SecurityRefusal(f"refusing to write through symlink: {path}")
    for ancestor in (normalized.parent, *normalized.parent.parents):
        if ancestor.is_symlink():
            raise SecurityRefusal(f"refusing to write through symlinked directory: {ancestor}")
    normalized.parent.mkdir(parents=True, exist_ok=True)
    return normalized
