"""Compatibility shim: safe archive extraction lives in src/repo_risk/core/extract.py."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from repo_risk.core.extract import (  # noqa: E402
    _BAD_CHARS,  # noqa: F401
    _MODE_SYMLINK,  # noqa: F401
    _MODE_TYPE_MASK,  # noqa: F401
    REPORT_LIST_LIMIT,
    WINDOWS_MAX_PATH,
    WINDOWS_RESERVED,
    _Extractor,  # noqa: F401
    _safe_rel,  # noqa: F401
    safe_extract,
)
from repo_risk.core.files import long_path  # noqa: E402

__all__ = [
    "REPORT_LIST_LIMIT",
    "WINDOWS_MAX_PATH",
    "WINDOWS_RESERVED",
    "long_path",
    "safe_extract",
]
