"""Entry point for the licenses collector; the code is in repo_risk.licenses."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.licenses.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
