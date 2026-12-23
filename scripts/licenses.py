"""Entry point for the licenses collector; the code is in repo_risk.licenses."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.licenses.classify import classify_expr, classify_id  # noqa: E402
from repo_risk.licenses.cli import main  # noqa: E402
from repo_risk.licenses.constants import COMMERCIAL, FILE_SIGNS, RANK, TABLE  # noqa: E402
from repo_risk.licenses.sources import depsdev_licenses  # noqa: E402

# re-exported until #10
__all__ = [
    "COMMERCIAL",
    "FILE_SIGNS",
    "RANK",
    "TABLE",
    "classify_expr",
    "classify_id",
    "depsdev_licenses",
    "main",
]

if __name__ == "__main__":
    main()
