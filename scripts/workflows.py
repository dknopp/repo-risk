"""Entry point of the workflows check; the code lives in src/repo_risk/source/workflows."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.source.workflows import find_zizmor, zizmor_env  # noqa: E402
from repo_risk.source.workflows.cli import main  # noqa: E402

__all__ = ["find_zizmor", "main", "zizmor_env"]

if __name__ == "__main__":
    main()
