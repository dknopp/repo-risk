"""Tag forensics for history.py: tags on no branch, and tags or history rewritten since Software
Heritage archived the repository. Read-only git commands against the bare clone."""

from __future__ import annotations

import subprocess
import urllib.parse

from common import Run, git, hardened_git_env, hardened_git_flags, http_request, parse_time

FS = "\x1f"
SWH = "https://archive.softwareheritage.org/api/1"
TAG_FIELDS = 7
# An older snapshot is one at least this many days before the newest
OLD_SNAPSHOT_DAYS = 180
SWH_PAGE_SIZE = 100
SWH_MAX_VISITS = 40
# `git merge-base --is-ancestor` exits 1 when the commit is not an ancestor
NOT_ANCESTOR = 1
TAG_PREFIX = "refs/tags/"


def tags_analysis(run: Run, max_tags: int) -> list[dict]:
    """The newest tags with their commit, signature and the branches that contain them."""
    fmt = FS.join(
        [
            "%(refname:short)",
            "%(objectname)",
            "%(objecttype)",
            "%(*objectname)",
            "%(creatordate:iso-strict)",
            "%(taggername)",
            "%(taggeremail)",
        ]
    )
    tag_lines = git(run, "for-each-ref", "--sort=-creatordate", f"--count={max_tags}", f"--format={fmt}", "refs/tags")
    tags = []
    for line in tag_lines.splitlines():
        fields = line.split(FS)
        if len(fields) < TAG_FIELDS:
            continue
        name, object_id, object_type, peeled, date, tagger, _tagger_email = fields
        commit = peeled or object_id
        branches = git(
            run, "for-each-ref", f"--contains={commit}", "--format=%(refname:short)", "refs/heads", check=False
        ).split()
        signed = None
        if object_type == "tag":
            body = git(run, "cat-file", "tag", object_id, check=False)
            signed = "BEGIN PGP SIGNATURE" in body or "BEGIN SSH SIGNATURE" in body
        tags.append(
            {
                "tag": name,
                "object": object_id,
                "type": "annotated" if object_type == "tag" else "lightweight",
                "commit": commit,
                "date": date,
                "tagger": tagger or None,
                "on_branches": branches[:5],
                "reachable_from_any_branch": bool(branches),
                "signed": signed,
            }
        )
    return tags


def swh_git_visits(origin: str, max_pages: int = 6) -> list[dict]:
    """Full-repository visits made by the git loader, newest first (other loaders archive single checkouts)."""
    visits, last = [], None
    for _ in range(max_pages):
        url = f"{SWH}/origin/{origin}/visits/?per_page={SWH_PAGE_SIZE}" + (f"&last_visit={last}" if last else "")
        page = http_request(url) or []
        if not page:
            break
        visits += [
            visit
            for visit in page
            if visit.get("type") == "git" and visit.get("snapshot") and visit.get("status") == "full"
        ]
        last = page[-1].get("visit")
        if len(page) < SWH_PAGE_SIZE or len(visits) >= SWH_MAX_VISITS:
            break
    return sorted(visits, key=lambda visit: visit.get("date") or "", reverse=True)


def _chosen_visits(visits: list[dict]) -> list[dict]:
    chosen = [visits[0]]
    newest = parse_time(visits[0].get("date"))
    older = [
        visit
        for visit in visits
        if newest and parse_time(visit.get("date")) and (newest - parse_time(visit["date"])).days >= OLD_SNAPSHOT_DAYS
    ]
    if older:
        chosen.append(older[0])
    elif len(visits) > 1:
        chosen.append(visits[-1])
    return chosen


def swh_compare(run: Run, target: dict, local_tags: list[dict]) -> dict | None:
    """Compare current tags and default branch with Software Heritage git snapshots (newest and ~6+ months old)."""
    origin = urllib.parse.quote(f"https://github.com/{target['full_name']}", safe="")
    visits = swh_git_visits(origin)
    if not visits:
        return {"archived": False}
    combined = {
        "archived": True,
        "snapshots": [],
        "rewritten_tags": [],
        "default_branch_rewritten": None,
        "missing_now": [],
    }
    seen_tags = set()
    for visit in _chosen_visits(visits):
        snapshot_diff = _swh_compare_snapshot(run, target, local_tags, visit)
        combined["snapshots"].append({"visit_date": visit.get("date"), "snapshot": visit["snapshot"]})
        for rewritten in snapshot_diff["rewritten_tags"]:
            if rewritten["tag"] not in seen_tags:
                seen_tags.add(rewritten["tag"])
                combined["rewritten_tags"].append(dict(rewritten, archived_on=visit.get("date")))
        if snapshot_diff["default_branch_rewritten"]:
            combined["default_branch_rewritten"] = dict(
                snapshot_diff["default_branch_rewritten"], archived_on=visit.get("date")
            )
        elif combined["default_branch_rewritten"] is None:
            combined["default_branch_rewritten"] = snapshot_diff["default_branch_rewritten"]
        combined["missing_now"] = sorted(set(combined["missing_now"]) | set(snapshot_diff["missing_now"]))[:50]
    return combined


def _default_branch_check(run: Run, target: dict, archived_head: str | None) -> dict | bool | None:
    if not (archived_head and target.get("default_branch_sha")):
        return None
    if git(run, "cat-file", "-t", archived_head, check=False).strip() != "commit":
        return {"archived_head": archived_head, "detail": "archived head commit no longer exists in the repository"}
    code = git_returncode(run, "merge-base", "--is-ancestor", archived_head, f"refs/heads/{target['default_branch']}")
    if code == NOT_ANCESTOR:
        return {"archived_head": archived_head, "detail": "archived head is not an ancestor of the current head"}
    return False


def _swh_compare_snapshot(run: Run, target: dict, local_tags: list[dict], visit: dict) -> dict:
    snapshot = http_request(f"{SWH}/snapshot/{visit['snapshot']}/?branches_count=1000&target_types=revision,release")
    branches = (snapshot or {}).get("branches") or {}
    comparison = {"rewritten_tags": [], "default_branch_rewritten": None, "missing_now": []}
    local = {f"{TAG_PREFIX}{tag['tag']}": tag for tag in local_tags}
    all_local = git(run, "for-each-ref", "--format=%(refname)\x1f%(objectname)", "refs/tags").splitlines()
    local_ids = dict(line.split(FS) for line in all_local if FS in line)
    for name, branch in branches.items():
        if not name.startswith(TAG_PREFIX) or not branch:
            continue
        current = local_ids.get(name)
        if current is None:
            comparison["missing_now"].append(name.removeprefix(TAG_PREFIX))
        elif current != branch.get("target"):
            comparison["rewritten_tags"].append(
                {
                    "tag": name.removeprefix(TAG_PREFIX),
                    "archived_target": branch.get("target"),
                    "current_object": current,
                    "current_commit": (local.get(name) or {}).get("commit"),
                }
            )
    head = branches.get(f"refs/heads/{target['default_branch']}") or {}
    comparison["default_branch_rewritten"] = _default_branch_check(run, target, head.get("target"))
    comparison["missing_now"] = comparison["missing_now"][:50]
    return comparison


def git_returncode(run: Run, *args: str) -> int:
    """The exit code of a read-only git command against the bare history clone."""
    completed = subprocess.run(
        ["git", *hardened_git_flags(run), f"--git-dir={run.git}", *args],
        capture_output=True,
        env=hardened_git_env(run),
        cwd=run.tmp_dir,
        timeout=120,
        check=False,
    )
    return completed.returncode
