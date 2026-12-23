"""Entry point of the scanners check; the code lives in src/repo_risk/source/scanners."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.source.scanners import parse_scanner_output, scanner_version  # noqa: E402
from repo_risk.source.scanners.cli import main  # noqa: E402

__all__ = ["main", "parse_scanner_output", "scanner_version"]

if __name__ == "__main__":
    main()
