"""Entry point for the reputation collector; the code is in repo_risk.project.reputation."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.project.reputation.cli import main  # noqa: E402
from repo_risk.project.reputation.constants import CONCERN_TERMS, ISSUE_TERM_GROUPS  # noqa: E402
from repo_risk.project.reputation.search import brave, hacker_news, issue_search, stackexchange  # noqa: E402

# re-exported until #10
__all__ = ["CONCERN_TERMS", "ISSUE_TERM_GROUPS", "brave", "hacker_news", "issue_search", "main", "stackexchange"]

if __name__ == "__main__":
    main()
