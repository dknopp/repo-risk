"""Entry point for the health collector; the code is in repo_risk.project.health."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.project.health.activity import activity, bus_factor  # noqa: E402
from repo_risk.project.health.cli import main  # noqa: E402
from repo_risk.project.health.github import issue_stats, scorecard  # noqa: E402

# re-exported until #10
__all__ = ["activity", "bus_factor", "issue_stats", "main", "scorecard"]

if __name__ == "__main__":
    main()
