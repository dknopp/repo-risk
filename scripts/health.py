"""Checkpoint E data: project stability and governance.

Repo metadata, OpenSSF Scorecard, release cadence, commit activity, bus factor,
issue responsiveness, funding, security policy, end-of-life data, and the composite
"xz precondition" (concentrated maintainership + declining activity + a fast-rising
newcomer), which is a review trigger, not an accusation.

Usage: python -I health.py <run_dir>
"""

from __future__ import annotations

import datetime as dt
import statistics
import sys
import urllib.parse
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    Run,
    gh_get,
    gh_paged,
    git,
    has_history,
    http_request,
    log,
    main_guard,
    parse_time,
    run_from_argv,
    safe_call,
)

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


def scorecard(full_name: str, errors: list) -> dict | None:
    """The OpenSSF Scorecard result for the repo, from either API host."""
    for host in ("https://api.scorecard.dev", "https://api.securityscorecards.dev"):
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


def bus_factor(counts: Counter, share: float = 0.5) -> int:
    """The fewest authors who together made at least share of the commits."""
    total = sum(counts.values())
    if not total:
        return 0
    accumulated, authors = 0, 0
    for _, count in counts.most_common():
        accumulated += count
        authors += 1
        if accumulated / total >= share:
            break
    return authors


def _windows(run: Run, branch: str, now: dt.datetime) -> tuple[Counter, dict, dict]:
    log_text = git(run, "log", f"refs/heads/{branch}", "--since=36.months", f"--format=%ae{FS}%aN{FS}%cI", timeout=600)
    by_month: Counter = Counter()
    windows = {"last_6m": Counter(), "last_12m": Counter(), "last_24m": Counter(), "prev_12m": Counter()}
    names: dict = {}
    for line in log_text.splitlines():
        fields = line.split(FS)
        if len(fields) != ACTIVITY_FIELDS:
            continue
        email, name, date = fields[0].lower(), fields[1], parse_time(fields[2])
        if not date:
            continue
        names.setdefault(email, name)
        age = (now - date).days
        by_month[date.strftime("%Y-%m")] += 1
        if age <= DAYS_6M:
            windows["last_6m"][email] += 1
        if age <= DAYS_12M:
            windows["last_12m"][email] += 1
        elif age <= DAYS_24M:
            windows["prev_12m"][email] += 1
        if age <= DAYS_24M:
            windows["last_24m"][email] += 1
    return by_month, windows, names


def _first_commits(run: Run, branch: str) -> dict:
    log_text = git(run, "log", f"refs/heads/{branch}", "--reverse", f"--format=%ae{FS}%cI", timeout=600)
    first_ever: dict = {}
    for line in log_text.splitlines():
        fields = line.split(FS)
        if len(fields) == ACTIVITY_FIELDS - 1:
            first_ever.setdefault(fields[0].lower(), fields[1])
    return first_ever


def _xz_precondition(windows: dict, names: dict, first_ever: dict, now: dt.datetime) -> dict:
    last_12m, prev_12m, last_6m, last_24m = (
        windows["last_12m"],
        windows["prev_12m"],
        windows["last_6m"],
        windows["last_24m"],
    )
    precondition = {"triggered": False, "components": {}}
    if not last_24m:
        return precondition
    top_email, top_commits = last_24m.most_common(1)[0]
    top_share = top_commits / max(1, sum(last_24m.values()))
    declined = (
        last_12m[top_email] < DECLINE_RATIO * prev_12m[top_email] if prev_12m[top_email] >= MIN_PRIOR_COMMITS else False
    )
    risers = []
    recent_total = sum(last_6m.values())
    for email, count in last_6m.most_common(10):
        first = parse_time(first_ever.get(email))
        if (
            first
            and (now - first).days <= DAYS_24M
            and count / max(1, recent_total) >= RISER_SHARE
            and email != top_email
        ):
            risers.append(
                {
                    "name": names.get(email),
                    "email_domain": email.split("@")[-1],
                    "share_last_6m": round(count / recent_total, 2),
                    "first_commit": first_ever.get(email),
                }
            )
    precondition["components"] = {
        "top_maintainer": names.get(top_email),
        "top_share_24m": round(top_share, 2),
        "top_maintainer_activity_declined": declined,
        "fast_rising_newcomers": risers,
    }
    precondition["triggered"] = top_share >= TOP_SHARE and bool(risers)
    return precondition


def activity(run: Run, branch: str) -> dict:
    """Commit activity, bus factor and the xz precondition over the last 36 months."""
    now = dt.datetime.now(dt.UTC)
    by_month, windows, names = _windows(run, branch, now)
    first_ever = _first_commits(run, branch)
    last_12m = windows["last_12m"]
    return {
        "commits_by_month_36m": dict(sorted(by_month.items())),
        "commits_last_12m": sum(last_12m.values()),
        "commits_prev_12m": sum(windows["prev_12m"].values()),
        "active_authors_last_12m": len(last_12m),
        "active_authors_last_6m": len(windows["last_6m"]),
        "bus_factor_12m": bus_factor(last_12m),
        "bus_factor_24m": bus_factor(windows["last_24m"]),
        "top_authors_12m": [
            {"name": names.get(email), "email_domain": email.split("@")[-1], "commits": count}
            for email, count in last_12m.most_common(10)
        ],
        "xz_precondition": _xz_precondition(windows, names, first_ever, now),
    }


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


def _release_cadence(full_name: str, now: dt.datetime, errors: list) -> dict:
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


def _days_since(now: dt.datetime, value: str | None) -> int | None:
    moment = parse_time(value)
    return (now - moment).days if moment else None


@main_guard
def main() -> None:
    """Collect stability and governance data and write data/health.json."""
    run = run_from_argv(__doc__)
    target = run.target
    full_name = target["full_name"]
    errors: list = []
    repo = run.read("repo.json", {}) or {}
    now = dt.datetime.now(dt.UTC)
    community = (
        safe_call(gh_get, f"/repos/{full_name}/community/profile", errors=errors, label="community profile") or {}
    )
    files = community.get("files") or {}
    funding_file = (run.src / ".github" / "FUNDING.yml").is_file() or (run.src / "FUNDING.yml").is_file()
    security_md = any((run.src / path).is_file() for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"))
    contributors = (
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
    end_of_life = safe_call(
        http_request,
        f"https://endoflife.date/api/{urllib.parse.quote(target['repo'].lower())}.json",
        errors=None,
        label="endoflife",
    )
    commit_activity = (
        safe_call(activity, run, target["default_branch"], errors=errors, label="activity")
        if has_history(run)
        else None
    )
    health = {
        "repo": {field: repo.get(field) for field in REPO_FIELDS},
        "days_since_last_push": _days_since(now, repo.get("pushed_at")),
        "repo_age_days": _days_since(now, repo.get("created_at")),
        "releases": _release_cadence(full_name, now, errors),
        "scorecard": scorecard(full_name, errors),
        "community_profile": {
            "health_percentage": community.get("health_percentage"),
            "has_code_of_conduct": bool(files.get("code_of_conduct")),
            "has_contributing": bool(files.get("contributing")),
            "has_security_policy": security_md,
            "has_funding_file": funding_file,
        },
        "contributors_all_time_top": [
            {
                "login": contributor.get("login"),
                "contributions": contributor.get("contributions"),
                "type": contributor.get("type"),
            }
            for contributor in contributors[:30]
        ],
        "contributors_sampled": len(contributors),
        "activity": commit_activity,
        "issues": issue_stats(full_name, errors),
        "end_of_life": end_of_life if isinstance(end_of_life, list) else None,
        "errors": errors,
    }
    run.write("health.json", health)
    log(
        f"health: scorecard={(health['scorecard'] or {}).get('score')}, "
        f"bus_factor_12m={(commit_activity or {}).get('bus_factor_12m')}"
    )


if __name__ == "__main__":
    main()
