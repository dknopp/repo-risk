"""Checkpoint E data: project stability and governance.

Repo metadata, OpenSSF Scorecard, release cadence, commit activity, bus factor,
issue responsiveness, funding, security policy, end-of-life data, and the composite
"xz precondition" (concentrated maintainership + declining activity + a fast-rising
newcomer), which is a review trigger, not an accusation.

Usage: python -I health.py <run_dir>
"""
from __future__ import annotations

import datetime as dt
import os
import statistics
import sys
import urllib.parse
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, gh, gh_paged, git, has_history, http_request, log, main_guard, parse_time,  # noqa: E402
                    run_from_argv, safe_call)

FS = "\x1f"


def scorecard(full: str, errors: list) -> dict | None:
    for host in ("https://api.scorecard.dev", "https://api.securityscorecards.dev"):
        r = safe_call(http_request, f"{host}/projects/github.com/{full}", errors=None, label="scorecard")
        if r:
            return {"source": host, "date": r.get("date"), "score": r.get("score"),
                    "checks": [{"name": c.get("name"), "score": c.get("score"), "reason": c.get("reason")} for c in r.get("checks") or []]}
    errors.append("Scorecard API: no result (project may not be in the weekly scan set)")
    return None


def bus_factor(counts: Counter, share: float = 0.5) -> int:
    total = sum(counts.values())
    if not total:
        return 0
    acc, n = 0, 0
    for _, c in counts.most_common():
        acc += c
        n += 1
        if acc / total >= share:
            break
    return n


def activity(run: Run, branch: str) -> dict:
    out = git(run, "log", f"refs/heads/{branch}", "--since=36.months", f"--format=%ae{FS}%aN{FS}%cI", timeout=600)
    now = dt.datetime.now(dt.timezone.utc)
    by_month: Counter = Counter()
    windows = {"last_6m": Counter(), "last_12m": Counter(), "last_24m": Counter(), "prev_12m": Counter()}
    first_in_36: dict = {}
    names: dict = {}
    for ln in out.splitlines():
        p = ln.split(FS)
        if len(p) != 3:
            continue
        email, name, date = p[0].lower(), p[1], parse_time(p[2])
        if not date:
            continue
        names.setdefault(email, name)
        age = (now - date).days
        by_month[date.strftime("%Y-%m")] += 1
        if age <= 183:
            windows["last_6m"][email] += 1
        if age <= 365:
            windows["last_12m"][email] += 1
        elif age <= 730:
            windows["prev_12m"][email] += 1
        if age <= 730:
            windows["last_24m"][email] += 1
        first_in_36[email] = date  # log is newest-first, so the last write is the earliest
    all_first = git(run, "log", f"refs/heads/{branch}", "--reverse", f"--format=%ae{FS}%cI", timeout=600)
    first_ever: dict = {}
    for ln in all_first.splitlines():
        p = ln.split(FS)
        if len(p) == 2:
            first_ever.setdefault(p[0].lower(), p[1])
    l12, p12, l6, l24 = windows["last_12m"], windows["prev_12m"], windows["last_6m"], windows["last_24m"]
    top24 = l24.most_common(1)[0] if l24 else None
    xz = {"triggered": False, "components": {}}
    if top24:
        top_email = top24[0]
        top_share = top24[1] / max(1, sum(l24.values()))
        decline = (l12[top_email] < 0.5 * p12[top_email]) if p12[top_email] >= 10 else False
        risers = []
        for e, c in l6.most_common(10):
            fe = parse_time(first_ever.get(e))
            if fe and (now - fe).days <= 730 and c / max(1, sum(l6.values())) >= 0.25 and e != top_email:
                risers.append({"name": names.get(e), "email_domain": e.split("@")[-1], "share_last_6m": round(c / sum(l6.values()), 2),
                               "first_commit": first_ever.get(e)})
        xz["components"] = {"top_maintainer": names.get(top_email), "top_share_24m": round(top_share, 2),
                            "top_maintainer_activity_declined": decline, "fast_rising_newcomers": risers}
        xz["triggered"] = top_share >= 0.6 and bool(risers)
    return {
        "commits_by_month_36m": dict(sorted(by_month.items())),
        "commits_last_12m": sum(l12.values()), "commits_prev_12m": sum(p12.values()),
        "active_authors_last_12m": len(l12), "active_authors_last_6m": len(l6),
        "bus_factor_12m": bus_factor(l12), "bus_factor_24m": bus_factor(l24),
        "top_authors_12m": [{"name": names.get(e), "email_domain": e.split("@")[-1], "commits": c} for e, c in l12.most_common(10)],
        "xz_precondition": xz,
    }


def issue_stats(full: str, errors: list) -> dict:
    closed = safe_call(gh_paged, f"/repos/{full}/issues", {"state": "closed", "sort": "updated", "direction": "desc"}, max_items=200,
                       errors=errors, label="closed issues") or []
    opened = safe_call(gh_paged, f"/repos/{full}/issues", {"state": "open", "sort": "created", "direction": "desc"}, max_items=200,
                       errors=errors, label="open issues") or []
    def is_issue(i):
        return "pull_request" not in i
    close_days = [(parse_time(i["closed_at"]) - parse_time(i["created_at"])).days for i in closed
                  if is_issue(i) and i.get("closed_at") and i.get("created_at")]
    prs = [i for i in closed if not is_issue(i)]
    unanswered = [i for i in opened if is_issue(i) and i.get("comments", 0) == 0
                  and parse_time(i.get("created_at")) and (dt.datetime.now(dt.timezone.utc) - parse_time(i["created_at"])).days > 30]
    return {"recent_closed_issues": len([i for i in closed if is_issue(i)]),
            "median_days_to_close_recent_issues": statistics.median(close_days) if close_days else None,
            "recent_closed_prs": len(prs),
            "open_issues_sampled": len([i for i in opened if is_issue(i)]),
            "open_issues_no_reply_over_30d": len(unanswered)}


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    t = run.target
    full = t["full_name"]
    errors: list = []
    repo = run.read("repo.json", {}) or {}
    now = dt.datetime.now(dt.timezone.utc)

    releases = safe_call(gh_paged, f"/repos/{full}/releases", max_items=100, errors=errors, label="releases") or []
    rel_dates = sorted(parse_time(r.get("published_at")) for r in releases if parse_time(r.get("published_at")) and not r.get("draft"))
    gaps = [(b - a).days for a, b in zip(rel_dates, rel_dates[1:])]
    community = safe_call(gh, f"/repos/{full}/community/profile", errors=errors, label="community profile") or {}
    files = community.get("files") or {}
    funding_file = os.path.isfile(os.path.join(run.src, ".github", "FUNDING.yml")) or os.path.isfile(os.path.join(run.src, "FUNDING.yml"))
    security_md = any(os.path.isfile(os.path.join(run.src, p)) for p in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"))
    contributors = safe_call(gh_paged, f"/repos/{full}/contributors", {"anon": "false"}, max_items=100, errors=errors, label="contributors") or []
    eol = safe_call(http_request, f"https://endoflife.date/api/{urllib.parse.quote(t['repo'].lower())}.json", errors=None, label="endoflife")

    act = safe_call(activity, run, t["default_branch"], errors=errors, label="activity") if has_history(run) else None
    out = {
        "repo": {k: repo.get(k) for k in ("created_at", "pushed_at", "archived", "disabled", "fork", "stargazers_count",
                                          "forks_count", "open_issues_count", "subscribers_count", "license", "owner", "parent", "topics")},
        "days_since_last_push": (now - parse_time(repo.get("pushed_at"))).days if parse_time(repo.get("pushed_at")) else None,
        "repo_age_days": (now - parse_time(repo.get("created_at"))).days if parse_time(repo.get("created_at")) else None,
        "releases": {"count_sampled": len(rel_dates), "latest": rel_dates[-1].isoformat() if rel_dates else None,
                     "days_since_latest": (now - rel_dates[-1]).days if rel_dates else None,
                     "median_days_between": statistics.median(gaps) if gaps else None},
        "scorecard": scorecard(full, errors),
        "community_profile": {"health_percentage": community.get("health_percentage"),
                              "has_code_of_conduct": bool(files.get("code_of_conduct")),
                              "has_contributing": bool(files.get("contributing")),
                              "has_security_policy": security_md,
                              "has_funding_file": funding_file},
        "contributors_all_time_top": [{"login": c.get("login"), "contributions": c.get("contributions"), "type": c.get("type")}
                                      for c in contributors[:30]],
        "contributors_sampled": len(contributors),
        "activity": act,
        "issues": issue_stats(full, errors),
        "end_of_life": eol if isinstance(eol, list) else None,
        "errors": errors,
    }
    run.write("health.json", out)
    log(f"health: scorecard={((out['scorecard'] or {}).get('score'))}, bus_factor_12m={(act or {}).get('bus_factor_12m')}")


if __name__ == "__main__":
    main()
