"""Checkpoint G data: contributor and maintainer governance signals from public GitHub data.

Behaviour, not identity. Collects only what assesses project risk (data minimisation):
account age at first contribution, public footprint, activity outside the project,
signing keys, public org membership, what the account changed here, and whether the
account still exists. It does NOT collect bios, locations, emails, social handles,
and never contacts LinkedIn or other people-search sites.

Usage: python -I contributors.py <run_dir>
"""

from __future__ import annotations

import datetime as dt
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    HttpError,
    Run,
    gh_get,
    load_config,
    log,
    main_guard,
    parse_time,
    read_text,
    run_from_argv,
    safe_call,
)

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


def governance_mentions(run: Run) -> dict:
    """GitHub logins (@name) listed in CODEOWNERS, MAINTAINERS and similar files, with the files."""
    found = {}
    for rel in GOVERNANCE_FILES:
        path = run.src / rel
        if path.is_file():
            for login in set(re.findall(r"@([A-Za-z0-9-]{1,39})\b", read_text(path, 400_000))):
                found.setdefault(login.lower(), []).append(rel)
    return found


def _candidate(candidates: dict, login: str) -> dict:
    return candidates.setdefault(login, {"commits_in_window": 0, "first_commit_here": None, "reasons": set()})


def _candidates(history: dict, health: dict, governance: dict) -> tuple[dict, Counter]:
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


def _activity(row: dict, login: str, full_name: str) -> list:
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


def _profile(row: dict, user: dict, candidate: dict, now: dt.datetime) -> None:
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


@main_guard
def main() -> None:
    """Profile the project's significant contributors and write data/contributors.json."""
    run = run_from_argv(__doc__)
    config = load_config()["contributors"]
    full_name = run.target["full_name"]
    errors: list = []
    history = run.read("history.json", {}) or {}
    governance = governance_mentions(run)
    candidates, flagged_by_login = _candidates(history, run.read("health.json", {}) or {}, governance)
    taggers = {tag.get("tagger") for tag in history.get("tags") or [] if tag.get("tagger")}
    ranked = sorted(candidates.items(), key=lambda item: (-flagged_by_login[item[0]], -item[1]["commits_in_window"]))
    now = dt.datetime.now(dt.UTC)
    rows = []
    for login, candidate in ranked[: int(config["max_profiles"])]:
        row = {
            "login": login,
            "relationship": sorted(candidate["reasons"]),
            "commits_in_window": candidate["commits_in_window"],
            "flagged_commits_in_window": flagged_by_login[login],
            "first_commit_here": candidate["first_commit_here"],
            "governance_files": governance.get(login.lower(), []),
            "flags": [],
        }
        try:
            user = gh_get(f"/users/{login}")
        except HttpError as error:
            if error.status == HTTP_NOT_FOUND:
                row["account_exists"] = False
                row["flags"].append("account no longer exists (deleted or suspended)")
                rows.append(row)
                continue
            errors.append(f"user {login}: {error}")
            continue
        _profile(row, user, candidate, now)
        orgs = _activity(row, login, full_name)
        if (
            (user.get("public_repos") or 0) <= SMALL_FOOTPRINT
            and (user.get("followers") or 0) <= SMALL_FOOTPRINT
            and not orgs
            and (candidate["commits_in_window"] >= SIGNIFICANT_COMMITS or flagged_by_login[login])
        ):
            row["flags"].append("very small public footprint for an account with significant or sensitive changes")
        if login in taggers:
            row["created_release_tags"] = True
        rows.append(row)
    contributors_report = {
        "profiles": rows,
        "candidates_considered": len(candidates),
        "method": "Public GitHub API only. No LinkedIn, no people-search, no bios/locations/emails stored.",
        "limitations": [
            "Accounts can be aged and curated for years (the xz persona took ~2.5 years).",
            (
                "Identity signals cannot clear code: trusted maintainers have been phished or turned "
                "(chalk, axios, node-ipc)."
            ),
            "Sockpuppet pressure campaigns in issues are only partly visible to these checks.",
        ],
        "errors": errors,
    }
    run.write("contributors.json", contributors_report)
    log(f"contributors: {len(rows)} profiles, {sum(1 for row in rows if row['flags'])} with flags")


if __name__ == "__main__":
    main()
