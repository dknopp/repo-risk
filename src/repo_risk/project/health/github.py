"""The health check's remote lookups: GitHub REST, plus the OpenSSF Scorecard and endoflife.date
lookups, which are keyed by the GitHub project."""

from __future__ import annotations

import datetime as dt
import statistics
import urllib.parse
from typing import Any

from repo_risk.core import gh_get, gh_paged, http_request, parse_time, safe_call
from repo_risk.project.health.constants import ENDOFLIFE_API, SCORECARD_HOSTS, UNANSWERED_DAYS


def community_profile(full_name: str, errors: list) -> dict:
    """GitHub's community profile of the repo, or an empty dict."""
    return safe_call(gh_get, f"/repos/{full_name}/community/profile", errors=errors, label="community profile") or {}


def top_contributors(full_name: str, errors: list) -> list:
    """The repo's contributors by commit count, up to 100."""
    return (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/contributors",
            {"anon": "false"},
            max_items=100,
            errors=errors,
            label="contributors",
        )
        or []
    )


def end_of_life(repo_name: str) -> Any:
    """What endoflife.date knows about a product named like the repo, or None."""
    return safe_call(
        http_request,
        f"{ENDOFLIFE_API}{urllib.parse.quote(repo_name.lower())}.json",
        errors=None,
        label="endoflife",
    )


def scorecard(full_name: str, errors: list) -> dict | None:
    """The OpenSSF Scorecard result for the repo, from either API host."""
    for host in SCORECARD_HOSTS:
        scorecard_report = safe_call(
            http_request, f"{host}/projects/github.com/{full_name}", errors=None, label="scorecard"
        )
        if scorecard_report:
            return {
                "source": host,
                "date": scorecard_report.get("date"),
                "score": scorecard_report.get("score"),
                "checks": [
                    {"name": check.get("name"), "score": check.get("score"), "reason": check.get("reason")}
                    for check in scorecard_report.get("checks") or []
                ],
            }
    errors.append("Scorecard API: no result (project may not be in the weekly scan set)")
    return None


def _is_issue(item: dict) -> bool:
    return "pull_request" not in item


def issue_stats(full_name: str, errors: list) -> dict:
    """Issue and pull-request responsiveness from the most recent closed and open items."""
    closed = (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/issues",
            {"state": "closed", "sort": "updated", "direction": "desc"},
            max_items=200,
            errors=errors,
            label="closed issues",
        )
        or []
    )
    opened = (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/issues",
            {"state": "open", "sort": "created", "direction": "desc"},
            max_items=200,
            errors=errors,
            label="open issues",
        )
        or []
    )
    close_days = [
        (parse_time(item["closed_at"]) - parse_time(item["created_at"])).days
        for item in closed
        if _is_issue(item) and item.get("closed_at") and item.get("created_at")
    ]
    pulls = [item for item in closed if not _is_issue(item)]
    unanswered = [
        item
        for item in opened
        if _is_issue(item)
        and item.get("comments", 0) == 0
        and parse_time(item.get("created_at"))
        and (dt.datetime.now(dt.UTC) - parse_time(item["created_at"])).days > UNANSWERED_DAYS
    ]
    return {
        "recent_closed_issues": len([item for item in closed if _is_issue(item)]),
        "median_days_to_close_recent_issues": statistics.median(close_days) if close_days else None,
        "recent_closed_prs": len(pulls),
        "open_issues_sampled": len([item for item in opened if _is_issue(item)]),
        "open_issues_no_reply_over_30d": len(unanswered),
    }


def release_cadence(full_name: str, now: dt.datetime, errors: list) -> dict:
    """How often the project has released, from its latest 100 GitHub releases."""
    releases = safe_call(gh_paged, f"/repos/{full_name}/releases", max_items=100, errors=errors, label="releases") or []
    dates = sorted(
        parse_time(release.get("published_at"))
        for release in releases
        if parse_time(release.get("published_at")) and not release.get("draft")
    )
    gaps = [(later - earlier).days for earlier, later in zip(dates, dates[1:], strict=False)]
    return {
        "count_sampled": len(dates),
        "latest": dates[-1].isoformat() if dates else None,
        "days_since_latest": (now - dates[-1]).days if dates else None,
        "median_days_between": statistics.median(gaps) if gaps else None,
    }
