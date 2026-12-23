"""Commit activity, bus factor and the xz precondition, from the history clone."""

from __future__ import annotations

import datetime as dt
from collections import Counter

from repo_risk.core import Run, git, parse_time
from repo_risk.project.health.constants import (
    ACTIVITY_FIELDS,
    DAYS_6M,
    DAYS_12M,
    DAYS_24M,
    DECLINE_RATIO,
    FS,
    MIN_PRIOR_COMMITS,
    RISER_SHARE,
    TOP_SHARE,
)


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
