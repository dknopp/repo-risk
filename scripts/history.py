"""Checkpoint D data (native engine): commit, tag and history forensics.

Reads the bare clone with read-only git commands and the GitHub API. Signals are
leads for the commit-forensics subagent; git author/committer metadata can be forged,
so metadata anomalies are weak signals and diffs of sensitive changes carry the weight.

Signals produced (each has a public rationale, see PROVENANCE.md):
- commits touching build, CI, install hooks, registry config, governance files,
  .gitattributes, binary files in test/fixture dirs, or agent instruction files
- unverified commits from authors who previously signed (signing regression)
- author/committer mismatch, future dates, author date long before commit date,
  commit dated earlier than its parent
- first-time authors touching sensitive paths
- tags whose commit is on no branch; tags that changed target since Software Heritage
  archived them; default-branch history rewritten since the archive visit
- force pushes reported by GitHub's repository activity API

Usage: python -I history.py <run_dir>
"""
from __future__ import annotations

import datetime as dt
import os
import re
import sys
import urllib.parse
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, gh_paged, git, has_history, http_request, load_config, log, main_guard, now_iso,  # noqa: E402
                    parse_time, run_from_argv, safe_call)

SENSITIVE = [
    ("ci_workflow", re.compile(r"^\.github/(workflows|actions)/|^\.gitlab-ci\.yml$|^\.circleci/|^azure-pipelines|^\.travis\.yml$|^Jenkinsfile$|^\.buildkite/", re.I)),
    ("build_system", re.compile(r"(^|/)(configure(\.ac|\.in)?|Makefile(\.am|\.in)?|CMakeLists\.txt|[^/]*\.cmake|[^/]*\.m4|meson\.build|build\.rs|binding\.gyp|"
                                r"setup\.py|setup\.cfg|pyproject\.toml|BUILD(\.bazel)?|WORKSPACE|[^/]*\.bzl|build\.gradle(\.kts)?|pom\.xml|"
                                r"Rakefile|[^/]*\.gemspec|conanfile\.py|Dockerfile[^/]*|build\.(sh|ps1|bat|cmd))$", re.I)),
    ("install_hook", re.compile(r"(^|/)(install|preinstall|postinstall|setup)\.(js|cjs|mjs|sh|ps1|py)$|(^|/)scripts/(install|post|pre)", re.I)),
    ("package_manifest", re.compile(r"(^|/)(package\.json|Cargo\.toml|go\.mod|composer\.json|Gemfile|requirements[^/]*\.txt|[^/]*\.csproj|pubspec\.yaml)$", re.I)),
    ("lockfile", re.compile(r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock)$", re.I)),
    ("registry_config", re.compile(r"(^|/)(\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.cargo/config(\.toml)?|nuget\.config|\.gemrc|bunfig\.toml)$", re.I)),
    ("git_attributes", re.compile(r"(^|/)(\.gitattributes|\.gitmodules|\.lfsconfig)$", re.I)),
    ("governance", re.compile(r"(^|/)(CODEOWNERS|MAINTAINERS(\.md)?|OWNERS|SECURITY\.md|GOVERNANCE\.md|\.github/FUNDING\.yml|\.github/dependabot\.yml|renovate\.json)$", re.I)),
    ("binary_fixture", re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?)/.*\.(xz|lzma|gz|bz2|zst|zip|7z|bin|dat|so|dll|exe|o|a|pyc|wasm|jar|class)$", re.I)),
    ("agent_instructions", re.compile(r"(^|/)(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.mcp\.json|copilot-instructions\.md|SKILL\.md)$|(^|/)\.(claude|cursor|codex|gemini)/", re.I)),
    ("prebuilt_binary", re.compile(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class)$", re.I)),
]
WEIGHT = {"ci_workflow": 3, "build_system": 3, "install_hook": 4, "registry_config": 4, "git_attributes": 3, "binary_fixture": 4,
          "prebuilt_binary": 3, "governance": 2, "agent_instructions": 2, "package_manifest": 1, "lockfile": 1}
WEBFLOW = {"noreply@github.com", "web-flow@github.com"}
FS, RS = "\x1f", "\x1e"


def categorize(path: str) -> list[str]:
    return [name for name, rx in SENSITIVE if rx.search(path)]


def read_log(run: Run, branch: str, max_commits: int, since_days: int | None) -> list[dict]:
    fmt = RS + FS.join(["%H", "%P", "%an", "%ae", "%aI", "%cn", "%ce", "%cI", "%s"])  # RS first: name-status lines follow the header
    since = [f"--since={since_days}.days"] if since_days else []
    out = git(run, "log", f"refs/heads/{branch}", *since, f"-n{max_commits}", "--no-color",
              f"--format={fmt}", "--name-status", "--no-renames", timeout=600)
    commits = []
    for chunk in out.split(RS):
        chunk = chunk.strip("\n")
        if not chunk.strip():
            continue
        lines = chunk.split("\n")
        head = lines[0].split(FS)
        if len(head) < 9:
            continue
        files = []
        for ln in lines[1:]:
            parts = ln.split("\t")
            if len(parts) >= 2:
                files.append({"status": parts[0][:1], "path": parts[-1]})
        commits.append({"sha": head[0], "parents": head[1].split(), "author_name": head[2], "author_email": head[3],
                         "author_date": head[4], "committer_name": head[5], "committer_email": head[6],
                         "commit_date": head[7], "subject": head[8][:200], "files": files})
    return commits


def first_seen(run: Run, branch: str) -> dict:
    """Earliest commit date per author email on the default branch (whole history)."""
    out = git(run, "log", f"refs/heads/{branch}", "--format=%ae\x1f%aI", "--reverse", timeout=600)
    first: dict = {}
    total: Counter = Counter()
    for ln in out.splitlines():
        if FS not in ln:
            continue
        e, d = ln.split(FS, 1)
        e = e.lower()
        total[e] += 1
        first.setdefault(e, d)
    return {"first": first, "total": total}


def api_verification(full: str, n: int, errors: list) -> dict:
    items = safe_call(gh_paged, f"/repos/{full}/commits", {"per_page": 100}, max_items=n, errors=errors, label="commits API") or []
    out = {}
    for c in items:
        v = (c.get("commit") or {}).get("verification") or {}
        out[c["sha"]] = {"verified": v.get("verified"), "reason": v.get("reason"),
                         "author_login": (c.get("author") or {}).get("login"),
                         "committer_login": (c.get("committer") or {}).get("login")}
    return out


def tags_analysis(run: Run, max_tags: int) -> list[dict]:
    fmt = FS.join(["%(refname:short)", "%(objectname)", "%(objecttype)", "%(*objectname)", "%(creatordate:iso-strict)",
                   "%(taggername)", "%(taggeremail)"])
    out = git(run, "for-each-ref", "--sort=-creatordate", f"--count={max_tags}", f"--format={fmt}", "refs/tags")
    tags = []
    for ln in out.splitlines():
        p = ln.split(FS)
        if len(p) < 7:
            continue
        name, obj, typ, peeled, date, tagger, temail = p
        commit = peeled or obj
        branches = git(run, "for-each-ref", f"--contains={commit}", "--format=%(refname:short)", "refs/heads", check=False).split()
        signed = None
        if typ == "tag":
            body = git(run, "cat-file", "tag", obj, check=False)
            signed = "BEGIN PGP SIGNATURE" in body or "BEGIN SSH SIGNATURE" in body
        tags.append({"tag": name, "object": obj, "type": "annotated" if typ == "tag" else "lightweight", "commit": commit,
                     "date": date, "tagger": tagger or None, "on_branches": branches[:5], "reachable_from_any_branch": bool(branches),
                     "signed": signed})
    return tags


SWH = "https://archive.softwareheritage.org/api/1"


def swh_git_visits(origin: str, max_pages: int = 6) -> list[dict]:
    """Full-repository visits made by the git loader, newest first (other loaders archive single checkouts)."""
    out, last = [], None
    for _ in range(max_pages):
        url = f"{SWH}/origin/{origin}/visits/?per_page=100" + (f"&last_visit={last}" if last else "")
        page = http_request(url) or []
        if not page:
            break
        out += [v for v in page if v.get("type") == "git" and v.get("snapshot") and v.get("status") == "full"]
        last = page[-1].get("visit")
        if len(page) < 100 or len(out) >= 40:
            break
    return sorted(out, key=lambda v: v.get("date") or "", reverse=True)


def swh_compare(run: Run, t: dict, local_tags: list[dict]) -> dict | None:
    """Compare current tags and default branch with Software Heritage git snapshots (newest and ~6+ months old)."""
    origin = urllib.parse.quote(f"https://github.com/{t['full_name']}", safe="")
    visits = swh_git_visits(origin)
    if not visits:
        return {"archived": False}
    chosen = [visits[0]]
    newest = parse_time(visits[0].get("date"))
    older = [v for v in visits if newest and parse_time(v.get("date")) and (newest - parse_time(v["date"])).days >= 180]
    if older:
        chosen.append(older[0])
    elif len(visits) > 1:
        chosen.append(visits[-1])
    combined = {"archived": True, "snapshots": [], "rewritten_tags": [], "default_branch_rewritten": None, "missing_now": []}
    seen_tags = set()
    for visit in chosen:
        r = _swh_compare_snapshot(run, t, local_tags, visit)
        combined["snapshots"].append({"visit_date": visit.get("date"), "snapshot": visit["snapshot"]})
        for rt in r["rewritten_tags"]:
            if rt["tag"] not in seen_tags:
                seen_tags.add(rt["tag"])
                combined["rewritten_tags"].append(dict(rt, archived_on=visit.get("date")))
        if r["default_branch_rewritten"]:
            combined["default_branch_rewritten"] = dict(r["default_branch_rewritten"], archived_on=visit.get("date"))
        elif combined["default_branch_rewritten"] is None:
            combined["default_branch_rewritten"] = r["default_branch_rewritten"]
        combined["missing_now"] = sorted(set(combined["missing_now"]) | set(r["missing_now"]))[:50]
    return combined


def _swh_compare_snapshot(run: Run, t: dict, local_tags: list[dict], visit: dict) -> dict:
    snap = http_request(f"{SWH}/snapshot/{visit['snapshot']}/?branches_count=1000&target_types=revision,release")
    branches = (snap or {}).get("branches") or {}
    res = {"rewritten_tags": [], "default_branch_rewritten": None, "missing_now": []}
    local = {f"refs/tags/{x['tag']}": x for x in local_tags}
    all_local = git(run, "for-each-ref", "--format=%(refname)\x1f%(objectname)", "refs/tags").splitlines()
    local_ids = dict(ln.split(FS) for ln in all_local if FS in ln)
    for name, b in branches.items():
        if not name.startswith("refs/tags/") or not b:
            continue
        cur = local_ids.get(name)
        if cur is None:
            res["missing_now"].append(name[10:])
        elif cur != b.get("target"):
            entry = local.get(name) or {}
            res["rewritten_tags"].append({"tag": name[10:], "archived_target": b.get("target"), "current_object": cur,
                                          "current_commit": entry.get("commit")})
    head = branches.get(f"refs/heads/{t['default_branch']}") or {}
    old = head.get("target")
    if old and t.get("default_branch_sha"):
        exists = git(run, "cat-file", "-t", old, check=False).strip() == "commit"
        if not exists:
            res["default_branch_rewritten"] = {"archived_head": old, "detail": "archived head commit no longer exists in the repository"}
        else:
            code = git_rc(run, "merge-base", "--is-ancestor", old, f"refs/heads/{t['default_branch']}")
            if code == 1:
                res["default_branch_rewritten"] = {"archived_head": old, "detail": "archived head is not an ancestor of the current head"}
            else:
                res["default_branch_rewritten"] = False
    res["missing_now"] = res["missing_now"][:50]
    return res


def git_rc(run: Run, *args: str) -> int:
    import subprocess
    from common import hardened_git_env, hardened_git_flags
    r = subprocess.run(["git", *hardened_git_flags(run), f"--git-dir={run.git}", *args], capture_output=True,
                       env=hardened_git_env(run), cwd=run.tmp, timeout=120)
    return r.returncode


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()["history"]
    t = run.target
    errors: list = []
    now = dt.datetime.now(dt.timezone.utc)
    verification = api_verification(t["full_name"], int(cfg["max_commits"]), errors)

    out: dict = {"engine": "native", "history_available": has_history(run), "window_days": cfg["days"],
                 "max_commits": cfg["max_commits"], "generated_at": now_iso()}
    if not has_history(run):
        out["note"] = "No local history clone; only API commit verification is available."
        out["api_commits"] = verification
        out["errors"] = errors
        run.write("history.json", out)
        return

    branch = t["default_branch"]
    commits = read_log(run, branch, int(cfg["max_commits"]), int(cfg["days"]))
    min_commits = min(30, int(cfg["max_commits"]))
    if len(commits) < min_commits:  # quiet project: review the last N commits regardless of age
        commits = read_log(run, branch, min_commits, None)
        out["window_extended"] = f"fewer than {min_commits} commits in {cfg['days']} days; reviewed the last {len(commits)} commits"
    seen = safe_call(first_seen, run, branch, default={"first": {}, "total": Counter()}, errors=errors, label="first-seen")
    window_start = parse_time(commits[-1]["commit_date"]) if commits else now

    signed_before: dict = defaultdict(bool)
    signals: list = []
    by_sha = {c["sha"]: c for c in commits}
    for c in reversed(commits):  # oldest first, so signing history accumulates
        v = verification.get(c["sha"], {})
        c["verified"] = v.get("verified")
        c["verification_reason"] = v.get("reason")
        c["author_login"] = v.get("author_login")
        c["committer_login"] = v.get("committer_login")
        email = c["author_email"].lower()
        cats = Counter()
        for f in c["files"]:
            for cat in categorize(f["path"]):
                cats[cat] += 1
            if f["status"] == "A" and re.search(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class|xz|lzma|bin)$", f["path"], re.I):
                cats["new_binary_file"] += 1
        c["sensitive_categories"] = dict(cats)
        score = sum(WEIGHT.get(k, 2) for k in cats)
        reasons = [f"touches {k} ({n})" for k, n in cats.items()]

        fs = (seen.get("first") or {}).get(email)
        c["author_first_commit"] = fs
        newcomer = bool(fs and window_start and parse_time(fs) and parse_time(fs) >= window_start)
        if newcomer and cats:
            score += 3
            reasons.append("first-time author (first commit inside the review window) changing sensitive paths")
        if c["committer_email"].lower() not in WEBFLOW and c["committer_email"].lower() != email and c["committer_name"] != c["author_name"]:
            score += 1
            reasons.append(f"author {c['author_name']} differs from committer {c['committer_name']}")
        ad, cd = parse_time(c["author_date"]), parse_time(c["commit_date"])
        if cd and cd > now + dt.timedelta(days=1):
            score += 3
            reasons.append("commit date is in the future")
        if ad and cd and (cd - ad).days > 60:
            score += 1
            reasons.append(f"authored {(cd - ad).days} days before it was committed")
        for p in c["parents"][:1]:
            pc = by_sha.get(p)
            if pc and cd and parse_time(pc["commit_date"]) and parse_time(pc["commit_date"]) - cd > dt.timedelta(days=1):
                score += 2
                reasons.append("commit dated earlier than its parent (clock skew or rewritten history)")
        if c["verified"] and c["committer_email"].lower() not in WEBFLOW:
            signed_before[email] = True   # the author's own signature, not GitHub's web-flow key
        elif c["verified"] is False and signed_before[email]:
            score += 3
            reasons.append(f"unverified commit from an author whose earlier commits were verified ({c['verification_reason']})")
        c["triage_score"] = score
        c["triage_reasons"] = reasons
        if score >= 3:
            signals.append({"sha": c["sha"], "date": c["commit_date"], "author": c["author_name"], "login": c["author_login"],
                            "subject": c["subject"], "score": score, "reasons": reasons})

    # ---- diffs for the riskiest commits (fetched lazily from the promisor remote; read-only)
    signals.sort(key=lambda s: (-s["score"], s["date"] or ""))
    max_kb = int(cfg["max_diff_kb"])
    diffs = []
    for s in signals[: int(cfg["max_diffs"])]:
        patch = safe_call(git, run, "show", "--no-color", "--stat", "--patch", "--no-ext-diff", "--no-textconv", "--find-renames",
                          s["sha"], timeout=300, errors=errors, label=f"diff {s['sha'][:10]}")
        if patch is None:
            continue
        truncated = len(patch) > max_kb * 1024
        path = os.path.join(run.diffs, f"{s['sha']}.patch")
        with open(path, "w", encoding="utf-8") as f:
            f.write(patch[: max_kb * 1024])
            if truncated:
                f.write(f"\n\n[repo-risk: diff truncated at {max_kb} KiB]\n")
        diffs.append({"sha": s["sha"], "file": os.path.relpath(path, run.root).replace(os.sep, "/"), "truncated": truncated})

    # ---- authors in window
    authors = Counter()
    for c in commits:
        authors[(c["author_name"], c["author_email"].lower(), c.get("author_login"))] += 1
    author_rows = [{"name": n, "email_domain": e.split("@")[-1], "login": l, "commits_in_window": k,
                    "first_commit": (seen.get("first") or {}).get(e), "total_commits": (seen.get("total") or {}).get(e, 0)}
                   for (n, e, l), k in authors.most_common(60)]

    tags = safe_call(tags_analysis, run, int(cfg["max_tags"]), default=[], errors=errors, label="tags")
    swh = safe_call(swh_compare, run, t, tags, errors=errors, label="Software Heritage") if cfg.get("software_heritage") else None
    force_pushes = safe_call(gh_paged, f"/repos/{t['full_name']}/activity", {"activity_type": "force_push"}, max_items=100,
                             errors=errors, label="force-push activity") or []
    force_pushes = [{"ref": f.get("ref"), "before": f.get("before"), "after": f.get("after"), "timestamp": f.get("timestamp"),
                     "actor": (f.get("actor") or {}).get("login")} for f in force_pushes]

    unverified = sum(1 for c in commits if c.get("verified") is False)
    out.update({
        "default_branch": branch,
        "commits_reviewed": len(commits),
        "window_first_commit_date": commits[-1]["commit_date"] if commits else None,
        "window_last_commit_date": commits[0]["commit_date"] if commits else None,
        "verified_share": round(sum(1 for c in commits if c.get("verified")) / len(commits), 3) if commits else None,
        "unverified_commits": unverified,
        "signals": signals[:200],
        "diffs": diffs,
        "authors_in_window": author_rows,
        "tags": tags,
        "orphan_tags": [x["tag"] for x in tags if not x["reachable_from_any_branch"]],
        "software_heritage": swh,
        "force_pushes": force_pushes,
        "commits": [{k: c.get(k) for k in ("sha", "author_name", "author_login", "author_date", "commit_date", "committer_name",
                                          "subject", "verified", "sensitive_categories", "triage_score")}
                    | {"files_changed": len(c["files"])} for c in commits],
        "errors": errors,
    })
    run.write("history.json", out)
    log(f"history: {len(commits)} commits, {len(signals)} signals, {len(diffs)} diffs, {len(out['orphan_tags'])} orphan tags")


if __name__ == "__main__":
    main()
