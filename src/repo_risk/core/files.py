"""Reading, walking and hashing files as data."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from pathlib import Path

from repo_risk.core.constants import BINARY_SHARE, WINDOWS_LONG_PATH

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}


def long_path(path: str | Path) -> str:
    """The path as a string, with the \\\\?\\ prefix Windows needs for long paths."""
    path = str(path)
    if os.name == "nt" and len(path) > WINDOWS_LONG_PATH and not path.startswith("\\\\?\\"):
        return "\\\\?\\" + path
    return path


def walk_files(root: str | Path, *, skip_dirs: Iterable[str] = SKIP_DIRS) -> Iterable[str]:
    """Yield relative POSIX paths of regular files under root."""
    root = Path(root)
    skip = set(skip_dirs)
    for dirpath, dirnames, filenames in root.walk():
        dirnames[:] = [name for name in dirnames if name not in skip]
        for filename in filenames:
            full = dirpath / filename
            if full.is_symlink():
                continue
            yield full.relative_to(root).as_posix()


def read_text(path: str | Path, limit: int = 4 << 20) -> str:
    """The first limit bytes of a file, decoded as UTF-8 (invalid bytes replaced)."""
    with Path(long_path(path)).open("rb") as source_file:
        return source_file.read(limit).decode("utf-8", "replace")


def is_binary_bytes(head: bytes) -> bool:
    """Whether the first bytes of a file look like binary rather than text."""
    if not head:
        return False
    if b"\x00" in head:
        return True
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b\x1b"
    nontext = head.translate(None, text_chars)
    # high bytes are common in UTF-8 text; only count them when invalid UTF-8
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        return len(nontext) / len(head) > BINARY_SHARE
    return False


def git_blob_sha1(content: bytes) -> str:
    """Object id git would give this content (used to compare artifacts to tags without fetching blobs)."""
    hasher = hashlib.sha1()
    hasher.update(b"blob %d\0" % len(content))
    hasher.update(content)
    return hasher.hexdigest()


def sha256_file(path: str | Path) -> str:
    """SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with Path(long_path(path)).open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()
