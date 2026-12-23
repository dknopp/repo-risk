"""Entry point for the history collector; the code is in repo_risk.history."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.history.cli import main  # noqa: E402
from repo_risk.history.constants import (  # noqa: E402
    COMMIT_FIELDS,
    FS,
    LATE_COMMIT_DAYS,
    LOG_FIELDS,
    MIN_REVIEWED_COMMITS,
    NAME_STATUS_FIELDS,
    NEW_BINARY,
    RS,
    SENSITIVE,
    SIGNAL_THRESHOLD,
    WEBFLOW,
    WEIGHT,
)
from repo_risk.history.github import api_verification  # noqa: E402
from repo_risk.history.gitlog import first_seen, read_log  # noqa: E402
from repo_risk.history.tags import swh_compare, tags_analysis  # noqa: E402
from repo_risk.history.triage import Triage, categorize  # noqa: E402

# re-exported until #10
__all__ = [
    "COMMIT_FIELDS",
    "FS",
    "LATE_COMMIT_DAYS",
    "LOG_FIELDS",
    "MIN_REVIEWED_COMMITS",
    "NAME_STATUS_FIELDS",
    "NEW_BINARY",
    "RS",
    "SENSITIVE",
    "SIGNAL_THRESHOLD",
    "Triage",
    "WEBFLOW",
    "WEIGHT",
    "api_verification",
    "categorize",
    "first_seen",
    "main",
    "read_log",
    "swh_compare",
    "tags_analysis",
]

if __name__ == "__main__":
    main()
