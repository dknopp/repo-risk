"""Entry point of the inventory check; the code lives in src/repo_risk/source/inventory."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.source.inventory import BIN_EXT, MAGIC, PATTERNS, scan_text  # noqa: E402
from repo_risk.source.inventory.cli import main  # noqa: E402

__all__ = ["BIN_EXT", "MAGIC", "PATTERNS", "main", "scan_text"]

if __name__ == "__main__":
    main()
