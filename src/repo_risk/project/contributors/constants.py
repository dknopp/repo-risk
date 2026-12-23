"""Thresholds, governance file names and report texts of the contributors check."""

from __future__ import annotations

import re

GOVERNANCE_FILES = (
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    "MAINTAINERS",
    "MAINTAINERS.md",
    "OWNERS",
    "GOVERNANCE.md",
)
HTTP_NOT_FOUND = 404
YOUNG_ACCOUNT_DAYS = 180
# "very small public footprint": at most this many public repos and followers ...
SMALL_FOOTPRINT = 2
# ... for an account with at least this many commits in the window (or flagged ones)
SIGNIFICANT_COMMITS = 5
GITHUB_MENTION = re.compile(r"@([A-Za-z0-9-]{1,39})\b")
GOVERNANCE_READ_LIMIT = 400_000
METHOD = "Public GitHub API only. No LinkedIn, no people-search, no bios/locations/emails stored."
LIMITATIONS = [
    "Accounts can be aged and curated for years (the xz persona took ~2.5 years).",
    "Identity signals cannot clear code: trusted maintainers have been phished or turned (chalk, axios, node-ipc).",
    "Sockpuppet pressure campaigns in issues are only partly visible to these checks.",
]
