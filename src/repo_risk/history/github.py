"""GitHub API data: signature verification of commits, and force pushes."""

from __future__ import annotations

from repo_risk.core import gh_paged, safe_call


def api_verification(full_name: str, max_commits: int, errors: list) -> dict:
    """GitHub's signature verification and account logins for the newest commits."""
    items = (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/commits",
            {"per_page": 100},
            max_items=max_commits,
            errors=errors,
            label="commits API",
        )
        or []
    )
    by_sha = {}
    for item in items:
        verification = (item.get("commit") or {}).get("verification") or {}
        by_sha[item["sha"]] = {
            "verified": verification.get("verified"),
            "reason": verification.get("reason"),
            "author_login": (item.get("author") or {}).get("login"),
            "committer_login": (item.get("committer") or {}).get("login"),
        }
    return by_sha


def force_pushes(full_name: str, errors: list) -> list:
    """The force pushes GitHub's repository activity API reports."""
    pushes = (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/activity",
            {"activity_type": "force_push"},
            max_items=100,
            errors=errors,
            label="force-push activity",
        )
        or []
    )
    return [
        {
            "ref": push.get("ref"),
            "before": push.get("before"),
            "after": push.get("after"),
            "timestamp": push.get("timestamp"),
            "actor": (push.get("actor") or {}).get("login"),
        }
        for push in pushes
    ]
