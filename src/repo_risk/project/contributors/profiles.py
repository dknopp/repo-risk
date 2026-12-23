"""Contributor candidates from the run's data, and their public GitHub profiles and activity."""

from __future__ import annotations

import datetime as dt
from collections import Counter

from repo_risk.core import Run, gh_get, parse_time, read_text, safe_call
from repo_risk.project.contributors.constants import (
    GITHUB_MENTION,
    GOVERNANCE_FILES,
    GOVERNANCE_READ_LIMIT,
    YOUNG_ACCOUNT_DAYS,
)


def governance_mentions(run: Run) -> dict:
    """GitHub logins (@name) listed in CODEOWNERS, MAINTAINERS and similar files, with the files."""
    found = {}
    for rel in GOVERNANCE_FILES:
        path = run.src / rel
        if path.is_file():
            for login in set(GITHUB_MENTION.findall(read_text(path, GOVERNANCE_READ_LIMIT))):
                found.setdefault(login.lower(), []).append(rel)
    return found


def _candidate(candidates: dict, login: str) -> dict:
    return candidates.setdefault(login, {"commits_in_window": 0, "first_commit_here": None, "reasons": set()})


def candidates(history: dict, health: dict, governance: dict) -> tuple[dict, Counter]:
    """Logins worth profiling with why, and how many flagged commits each authored."""
    candidates: dict = {}
    for author in history.get("authors_in_window") or []:
        if author.get("login"):
            candidate = candidates.setdefault(
                author["login"],
                {"commits_in_window": 0, "first_commit_here": author.get("first_commit"), "reasons": set()},
            )
            candidate["commits_in_window"] += author.get("commits_in_window", 0)
            candidate["reasons"].add("recent author")
    flagged_by_login: Counter = Counter()
    for signal in history.get("signals") or []:
        if signal.get("login"):
            flagged_by_login[signal["login"]] += 1
            _candidate(candidates, signal["login"])["reasons"].add("authored flagged commits")
    for contributor in health.get("contributors_all_time_top") or []:
        if contributor.get("login") and contributor.get("type") == "User":
            _candidate(candidates, contributor["login"])["reasons"].add("top all-time contributor")
    for login in governance:
        _candidate(candidates, login)["reasons"].add("listed in governance file")
    return candidates, flagged_by_login


def public_activity(row: dict, login: str, full_name: str) -> list:
    """Add orgs, signing keys, recent public events and owned repos to row; return the orgs."""
    orgs = safe_call(gh_get, f"/users/{login}/orgs", default=[], errors=None, label="orgs") or []
    row["public_orgs"] = [org.get("login") for org in orgs][:15]
    keys = safe_call(gh_get, f"/users/{login}/gpg_keys", default=[], errors=None, label="gpg keys") or []
    ssh_keys = (
        safe_call(gh_get, f"/users/{login}/ssh_signing_keys", default=[], errors=None, label="ssh signing keys") or []
    )
    row["has_public_signing_keys"] = bool(keys or ssh_keys)
    events = (
        safe_call(gh_get, f"/users/{login}/events/public", {"per_page": 100}, default=[], errors=None, label="events")
        or []
    )
    repos = Counter((event.get("repo") or {}).get("name") for event in events)
    row["recent_public_events"] = sum(repos.values())
    row["recent_event_share_in_this_repo"] = round(repos.get(full_name, 0) / sum(repos.values()), 2) if repos else None
    row["recent_other_repos"] = [repo for repo, _ in repos.most_common(8) if repo != full_name][:6]
    owned = (
        safe_call(
            gh_get,
            f"/users/{login}/repos",
            {"type": "owner", "sort": "pushed", "per_page": 30},
            default=[],
            errors=None,
            label="repos",
        )
        or []
    )
    row["owned_non_fork_repos_sampled"] = sum(1 for repo in owned if not repo.get("fork"))
    return orgs


def profile(row: dict, user: dict, candidate: dict, now: dt.datetime) -> None:
    """Add the account facts of user to row, flagging an account that was young at its first commit."""
    created = parse_time(user.get("created_at"))
    row.update(
        {
            "account_exists": True,
            "type": user.get("type"),
            "account_created": user.get("created_at"),
            "public_repos": user.get("public_repos"),
            "followers": user.get("followers"),
            "following": user.get("following"),
            "company": user.get("company"),
            "blog": user.get("blog") or None,
            "display_name": user.get("name"),
        }
    )
    first_commit = parse_time(candidate["first_commit_here"])
    if created and first_commit:
        age = (first_commit - created).days
        row["account_age_days_at_first_contribution"] = age
        if age < YOUNG_ACCOUNT_DAYS:
            row["flags"].append(f"account was {age} days old at its first commit here")
    if created:
        row["account_age_days"] = (now - created).days
