"""Entry point for the contributors collector; the code is in repo_risk.project.contributors."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.project.contributors.cli import main  # noqa: E402
from repo_risk.project.contributors.constants import GOVERNANCE_FILES  # noqa: E402
from repo_risk.project.contributors.profiles import governance_mentions  # noqa: E402

# re-exported until #10
__all__ = ["GOVERNANCE_FILES", "governance_mentions", "main"]

if __name__ == "__main__":
    main()
