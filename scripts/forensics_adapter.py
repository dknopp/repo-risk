"""Entry point of the repo_forensics check; the code lives in src/repo_risk/source/forensics."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.source.forensics import LICENSE_NOTICE, find_bash, find_install  # noqa: E402
from repo_risk.source.forensics.cli import main  # noqa: E402

__all__ = ["LICENSE_NOTICE", "find_bash", "find_install", "main"]

if __name__ == "__main__":
    main()
