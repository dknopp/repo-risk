"""Thresholds, field lists and API addresses of the health check."""

from __future__ import annotations

FS = "\x1f"
DAYS_6M, DAYS_12M, DAYS_24M = 183, 365, 730
ACTIVITY_FIELDS = 3
# xz precondition thresholds
MIN_PRIOR_COMMITS = 10
DECLINE_RATIO = 0.5
RISER_SHARE = 0.25
TOP_SHARE = 0.6
UNANSWERED_DAYS = 30
REPO_FIELDS = (
    "created_at",
    "pushed_at",
    "archived",
    "disabled",
    "fork",
    "stargazers_count",
    "forks_count",
    "open_issues_count",
    "subscribers_count",
    "license",
    "owner",
    "parent",
    "topics",
)
SCORECARD_HOSTS = ("https://api.scorecard.dev", "https://api.securityscorecards.dev")
ENDOFLIFE_API = "https://endoflife.date/api/"
SECURITY_POLICY_FILES = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
FUNDING_FILES = (".github/FUNDING.yml", "FUNDING.yml")
TOP_CONTRIBUTORS = 30
