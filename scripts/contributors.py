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
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import HttpError, Run, gh, load_config, log, main_guard, parse_time, read_text, run_from_argv, safe_call  # noqa: E402


def governance_mentions(run: Run) -> dict:
    found = {}
    for rel in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", "MAINTAINERS", "MAINTAINERS.md", "OWNERS", "GOVERNANCE.md"):
        p = os.path.join(run.src, rel)
        if os.path.isfile(p):
            for login in set(re.findall(r"@([A-Za-z0-9-]{1,39})\b", read_text(p, 400_000))):
                found.setdefault(login.lower(), []).append(rel)
    return found


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()["contributors"]
    t = run.target
    errors: list = []
    hist = run.read("history.json", {}) or {}
    health = run.read("health.json", {}) or {}

    cand: dict = {}
    for a in hist.get("authors_in_window") or []:
        if a.get("login"):
            c = cand.setdefault(a["login"], {"commits_in_window": 0, "first_commit_here": a.get("first_commit"), "reasons": set()})
            c["commits_in_window"] += a.get("commits_in_window", 0)
            c["reasons"].add("recent author")
    sensitive_by_login: Counter = Counter()
    for s in hist.get("signals") or []:
        if s.get("login"):
            sensitive_by_login[s["login"]] += 1
            cand.setdefault(s["login"], {"commits_in_window": 0, "first_commit_here": None, "reasons": set()})["reasons"].add("authored flagged commits")
    for c in health.get("contributors_all_time_top") or []:
        if c.get("login") and c.get("type") == "User":
            cand.setdefault(c["login"], {"commits_in_window": 0, "first_commit_here": None, "reasons": set()})["reasons"].add("top all-time contributor")
    tag_taggers = {x.get("tagger") for x in hist.get("tags") or [] if x.get("tagger")}
    gov = governance_mentions(run)
    for login in gov:
        cand.setdefault(login, {"commits_in_window": 0, "first_commit_here": None, "reasons": set()})["reasons"].add("listed in governance file")

    ranked = sorted(cand.items(), key=lambda kv: (-sensitive_by_login[kv[0]], -kv[1]["commits_in_window"]))
    now = dt.datetime.now(dt.timezone.utc)
    rows = []
    for login, c in ranked[: int(cfg["max_profiles"])]:
        row = {"login": login, "relationship": sorted(c["reasons"]), "commits_in_window": c["commits_in_window"],
               "flagged_commits_in_window": sensitive_by_login[login], "first_commit_here": c["first_commit_here"],
               "governance_files": gov.get(login.lower(), []), "flags": []}
        try:
            u = gh(f"/users/{login}")
        except HttpError as e:
            if e.status == 404:
                row["account_exists"] = False
                row["flags"].append("account no longer exists (deleted or suspended)")
                rows.append(row)
                continue
            errors.append(f"user {login}: {e}")
            continue
        created = parse_time(u.get("created_at"))
        row.update({"account_exists": True, "type": u.get("type"), "account_created": u.get("created_at"),
                    "public_repos": u.get("public_repos"), "followers": u.get("followers"), "following": u.get("following"),
                    "company": u.get("company"), "blog": u.get("blog") or None, "display_name": u.get("name")})
        fc = parse_time(c["first_commit_here"])
        if created and fc:
            row["account_age_days_at_first_contribution"] = (fc - created).days
            if (fc - created).days < 180:
                row["flags"].append(f"account was {(fc - created).days} days old at its first commit here")
        if created:
            row["account_age_days"] = (now - created).days
        orgs = safe_call(gh, f"/users/{login}/orgs", default=[], errors=None, label="orgs") or []
        row["public_orgs"] = [o.get("login") for o in orgs][:15]
        keys = safe_call(gh, f"/users/{login}/gpg_keys", default=[], errors=None, label="gpg keys") or []
        ssh_sign = safe_call(gh, f"/users/{login}/ssh_signing_keys", default=[], errors=None, label="ssh signing keys") or []
        row["has_public_signing_keys"] = bool(keys or ssh_sign)
        events = safe_call(gh, f"/users/{login}/events/public", {"per_page": 100}, default=[], errors=None, label="events") or []
        repos = Counter((e.get("repo") or {}).get("name") for e in events)
        row["recent_public_events"] = sum(repos.values())
        row["recent_event_share_in_this_repo"] = round(repos.get(t["full_name"], 0) / sum(repos.values()), 2) if repos else None
        row["recent_other_repos"] = [r for r, _ in repos.most_common(8) if r != t["full_name"]][:6]
        own = safe_call(gh, f"/users/{login}/repos", {"type": "owner", "sort": "pushed", "per_page": 30}, default=[], errors=None, label="repos") or []
        row["owned_non_fork_repos_sampled"] = sum(1 for r in own if not r.get("fork"))
        if (u.get("public_repos") or 0) <= 2 and (u.get("followers") or 0) <= 2 and not orgs and (c["commits_in_window"] >= 5 or sensitive_by_login[login]):
            row["flags"].append("very small public footprint for an account with significant or sensitive changes")
        if login in tag_taggers:
            row["created_release_tags"] = True
        rows.append(row)

    out = {"profiles": rows, "candidates_considered": len(cand),
           "method": "Public GitHub API only. No LinkedIn, no people-search, no bios/locations/emails stored.",
           "limitations": ["Accounts can be aged and curated for years (the xz persona took ~2.5 years).",
                           "Identity signals cannot clear code: trusted maintainers have been phished or turned (chalk, axios, node-ipc).",
                           "Sockpuppet pressure campaigns in issues are only partly visible to these checks."],
           "errors": errors}
    run.write("contributors.json", out)
    log(f"contributors: {len(rows)} profiles, {sum(1 for r in rows if r['flags'])} with flags")


if __name__ == "__main__":
    main()
