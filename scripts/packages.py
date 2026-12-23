"""Entry point of the packages check; the code lives in src/repo_risk/supply_chain/packages."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.supply_chain.packages.cli import main  # noqa: E402

__all__ = ["main"]

if __name__ == "__main__":
    main()
