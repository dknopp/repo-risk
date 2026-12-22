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
  archived them; default-branch history rewritten since the archive visit (history_tags.py)
- force pushes reported by GitHub's repository activity API

Usage: python -I history.py <run_dir>
"""

from __future__ import annotations

import datetime as dt
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    Run,
    gh_paged,
    git,
    has_history,
    load_config,
    log,
    main_guard,
    now_iso,
    parse_time,
    run_from_argv,
    safe_call,
)
from history_tags import swh_compare, tags_analysis  # noqa: E402

SENSITIVE = [
    (
        "ci_workflow",
        re.compile(
            r"^\.github/(workflows|actions)/|^\.gitlab-ci\.yml$|^\.circleci/|^azure-pipelines|^\.travis\.yml$"
            r"|^Jenkinsfile$|^\.buildkite/",
            re.I,
        ),
    ),
    (
        "build_system",
        re.compile(
            r"(^|/)(configure(\.ac|\.in)?|Makefile(\.am|\.in)?|CMakeLists\.txt|[^/]*\.cmake|[^/]*\.m4|meson\.build"
            r"|build\.rs|binding\.gyp|"
            r"setup\.py|setup\.cfg|pyproject\.toml|BUILD(\.bazel)?|WORKSPACE|[^/]*\.bzl|build\.gradle(\.kts)?|pom\.xml|"
            r"Rakefile|[^/]*\.gemspec|conanfile\.py|Dockerfile[^/]*|build\.(sh|ps1|bat|cmd))$",
            re.I,
        ),
    ),
    (
        "install_hook",
        re.compile(
            r"(^|/)(install|preinstall|postinstall|setup)\.(js|cjs|mjs|sh|ps1|py)$|(^|/)scripts/(install|post|pre)",
            re.I,
        ),
    ),
    (
        "package_manifest",
        re.compile(
            r"(^|/)(package\.json|Cargo\.toml|go\.mod|composer\.json|Gemfile|requirements[^/]*\.txt|[^/]*\.csproj"
            r"|pubspec\.yaml)$",
            re.I,
        ),
    ),
    (
        "lockfile",
        re.compile(
            r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock"
            r"|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock)$",
            re.I,
        ),
    ),
    (
        "registry_config",
        re.compile(
            r"(^|/)(\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.cargo/config(\.toml)?|nuget\.config|\.gemrc"
            r"|bunfig\.toml)$",
            re.I,
        ),
    ),
    ("git_attributes", re.compile(r"(^|/)(\.gitattributes|\.gitmodules|\.lfsconfig)$", re.I)),
    (
        "governance",
        re.compile(
            r"(^|/)(CODEOWNERS|MAINTAINERS(\.md)?|OWNERS|SECURITY\.md|GOVERNANCE\.md|\.github/FUNDING\.yml"
            r"|\.github/dependabot\.yml|renovate\.json)$",
            re.I,
        ),
    ),
    (
        "binary_fixture",
        re.compile(
            r"(^|/)(tests?|testdata|test_data|fixtures?)/.*\.(xz|lzma|gz|bz2|zst|zip|7z|bin|dat|so|dll|exe|o|a|pyc"
            r"|wasm|jar|class)$",
            re.I,
        ),
    ),
    (
        "agent_instructions",
        re.compile(
            r"(^|/)(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.mcp\.json|copilot-instructions\.md"
            r"|SKILL\.md)$|(^|/)\.(claude|cursor|codex|gemini)/",
            re.I,
        ),
    ),
    ("prebuilt_binary", re.compile(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class)$", re.I)),
]
WEIGHT = {
    "ci_workflow": 3,
    "build_system": 3,
    "install_hook": 4,
    "registry_config": 4,
    "git_attributes": 3,
    "binary_fixture": 4,
    "prebuilt_binary": 3,
    "governance": 2,
    "agent_instructions": 2,
    "package_manifest": 1,
    "lockfile": 1,
}
NEW_BINARY = re.compile(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class|xz|lzma|bin)$", re.I)
WEBFLOW = {"noreply@github.com", "web-flow@github.com"}
FS, RS = "\x1f", "\x1e"
LOG_FIELDS = ["%H", "%P", "%an", "%ae", "%aI", "%cn", "%ce", "%cI", "%s"]
NAME_STATUS_FIELDS = 2
SIGNAL_THRESHOLD = 3
# authored this many days before it was committed is unusual
LATE_COMMIT_DAYS = 60
MIN_REVIEWED_COMMITS = 30
COMMIT_FIELDS = (
    "sha",
    "author_name",
    "author_login",
    "author_date",
    "commit_date",
    "committer_name",
    "subject",
    "verified",
    "sensitive_categories",
    "triage_score",
)


def categorize(path: str) -> list[str]:
    """The sensitive-path categories a file path falls into."""
    return [name for name, pattern in SENSITIVE if pattern.search(path)]


def _parse_commit(chunk: str) -> dict | None:
    lines = chunk.split("\n")
    head = lines[0].split(FS)
    if len(head) < len(LOG_FIELDS):
        return None
    files = []
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) >= NAME_STATUS_FIELDS:
            files.append({"status": parts[0][:1], "path": parts[-1]})
    return {
        "sha": head[0],
        "parents": head[1].split(),
        "author_name": head[2],
        "author_email": head[3],
        "author_date": head[4],
        "committer_name": head[5],
        "committer_email": head[6],
        "commit_date": head[7],
        "subject": head[8][:200],
        "files": files,
    }


def read_log(run: Run, branch: str, max_commits: int, since_days: int | None) -> list[dict]:
    """The branch's newest commits with their changed files."""
    fmt = RS + FS.join(LOG_FIELDS)  # RS first: name-status lines follow the header
    since = [f"--since={since_days}.days"] if since_days else []
    log_text = git(
        run,
        "log",
        f"refs/heads/{branch}",
        *since,
        f"-n{max_commits}",
        "--no-color",
        f"--format={fmt}",
        "--name-status",
        "--no-renames",
        timeout=600,
    )
    commits = []
    for chunk in log_text.split(RS):
        if chunk.strip():
            commit = _parse_commit(chunk.strip("\n"))
            if commit:
                commits.append(commit)
    return commits


def first_seen(run: Run, branch: str) -> dict:
    """Earliest commit date per author email on the default branch (whole history)."""
    log_text = git(run, "log", f"refs/heads/{branch}", "--format=%ae\x1f%aI", "--reverse", timeout=600)
    first: dict = {}
    total: Counter = Counter()
    for line in log_text.splitlines():
        if FS not in line:
            continue
        email, date = line.split(FS, 1)
        email = email.lower()
        total[email] += 1
        first.setdefault(email, date)
    return {"first": first, "total": total}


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


class Triage:
    """Scores commits oldest first, so each author's signing history accumulates."""

    def __init__(self, commits: list[dict], seen: dict, window_start: dt.datetime | None, now: dt.datetime) -> None:
        self.seen, self.window_start, self.now = seen, window_start, now
        self.by_sha = {commit["sha"]: commit for commit in commits}
        self.signed_before: dict = defaultdict(bool)

    @staticmethod
    def _categories(commit: dict) -> Counter:
        categories = Counter()
        for changed in commit["files"]:
            for category in categorize(changed["path"]):
                categories[category] += 1
            if changed["status"] == "A" and NEW_BINARY.search(changed["path"]):
                categories["new_binary_file"] += 1
        return categories

    def _date_reasons(self, commit: dict) -> tuple[int, list[str]]:
        score, reasons = 0, []
        authored, committed = parse_time(commit["author_date"]), parse_time(commit["commit_date"])
        if committed and committed > self.now + dt.timedelta(days=1):
            score += 3
            reasons.append("commit date is in the future")
        if authored and committed and (committed - authored).days > LATE_COMMIT_DAYS:
            score += 1
            reasons.append(f"authored {(committed - authored).days} days before it was committed")
        for parent_sha in commit["parents"][:1]:
            parent = self.by_sha.get(parent_sha)
            parent_date = parse_time(parent["commit_date"]) if parent else None
            if committed and parent_date and parent_date - committed > dt.timedelta(days=1):
                score += 2
                reasons.append("commit dated earlier than its parent (clock skew or rewritten history)")
        return score, reasons

    def score(self, commit: dict) -> int:
        """Annotate the commit with its categories, score and reasons; return the score."""
        email = commit["author_email"].lower()
        committer_email = commit["committer_email"].lower()
        categories = self._categories(commit)
        commit["sensitive_categories"] = dict(categories)
        score = sum(WEIGHT.get(category, 2) for category in categories)
        reasons = [f"touches {category} ({count})" for category, count in categories.items()]
        first = (self.seen.get("first") or {}).get(email)
        commit["author_first_commit"] = first
        newcomer = bool(first and self.window_start and parse_time(first) and parse_time(first) >= self.window_start)
        if newcomer and categories:
            score += 3
            reasons.append("first-time author (first commit inside the review window) changing sensitive paths")
        if (
            committer_email not in WEBFLOW
            and committer_email != email
            and commit["committer_name"] != commit["author_name"]
        ):
            score += 1
            reasons.append(f"author {commit['author_name']} differs from committer {commit['committer_name']}")
        date_score, date_reasons = self._date_reasons(commit)
        score += date_score
        reasons += date_reasons
        if commit["verified"] and committer_email not in WEBFLOW:
            self.signed_before[email] = True  # the author's own signature, not GitHub's web-flow key
        elif commit["verified"] is False and self.signed_before[email]:
            score += 3
            reasons.append(
                "unverified commit from an author whose earlier commits were verified "
                f"({commit['verification_reason']})"
            )
        commit["triage_score"] = score
        commit["triage_reasons"] = reasons
        return score


def _triage_signals(commits: list[dict], verification: dict, seen: dict, now: dt.datetime) -> list:
    window_start = parse_time(commits[-1]["commit_date"]) if commits else now
    triage = Triage(commits, seen, window_start, now)
    signals = []
    for commit in reversed(commits):  # oldest first, so signing history accumulates
        verified = verification.get(commit["sha"], {})
        commit["verified"] = verified.get("verified")
        commit["verification_reason"] = verified.get("reason")
        commit["author_login"] = verified.get("author_login")
        commit["committer_login"] = verified.get("committer_login")
        score = triage.score(commit)
        if score >= SIGNAL_THRESHOLD:
            signals.append(
                {
                    "sha": commit["sha"],
                    "date": commit["commit_date"],
                    "author": commit["author_name"],
                    "login": commit["author_login"],
                    "subject": commit["subject"],
                    "score": score,
                    "reasons": commit["triage_reasons"],
                }
            )
    signals.sort(key=lambda signal: (-signal["score"], signal["date"] or ""))
    return signals


def _save_diffs(run: Run, signals: list, config: dict, errors: list) -> list:
    """Diffs of the riskiest commits (fetched lazily from the promisor remote; read-only)."""
    max_bytes = int(config["max_diff_kb"]) * 1024
    diffs = []
    for signal in signals[: int(config["max_diffs"])]:
        patch = safe_call(
            git,
            run,
            "show",
            "--no-color",
            "--stat",
            "--patch",
            "--no-ext-diff",
            "--no-textconv",
            "--find-renames",
            signal["sha"],
            timeout=300,
            errors=errors,
            label=f"diff {signal['sha'][:10]}",
        )
        if patch is None:
            continue
        truncated = len(patch) > max_bytes
        path = run.diffs / f"{signal['sha']}.patch"
        trailer = f"\n\n[repo-risk: diff truncated at {max_bytes // 1024} KiB]\n" if truncated else ""
        path.write_text(patch[:max_bytes] + trailer, encoding="utf-8")
        diffs.append({"sha": signal["sha"], "file": path.relative_to(run.root).as_posix(), "truncated": truncated})
    return diffs


def _author_rows(commits: list[dict], seen: dict) -> list:
    authors = Counter()
    for commit in commits:
        authors[(commit["author_name"], commit["author_email"].lower(), commit.get("author_login"))] += 1
    return [
        {
            "name": name,
            "email_domain": email.split("@")[-1],
            "login": login,
            "commits_in_window": count,
            "first_commit": (seen.get("first") or {}).get(email),
            "total_commits": (seen.get("total") or {}).get(email, 0),
        }
        for (name, email, login), count in authors.most_common(60)
    ]


def _force_pushes(full_name: str, errors: list) -> list:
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


def _review_commits(run: Run, branch: str, config: dict, history: dict) -> list:
    commits = read_log(run, branch, int(config["max_commits"]), int(config["days"]))
    min_commits = min(MIN_REVIEWED_COMMITS, int(config["max_commits"]))
    if len(commits) < min_commits:  # quiet project: review the last N commits regardless of age
        commits = read_log(run, branch, min_commits, None)
        history["window_extended"] = (
            f"fewer than {min_commits} commits in {config['days']} days; reviewed the last {len(commits)} commits"
        )
    return commits


@main_guard
def main() -> None:
    """Collect commit, tag and history signals and write data/history.json."""
    run = run_from_argv(__doc__)
    config = load_config()["history"]
    target = run.target
    errors: list = []
    verification = api_verification(target["full_name"], int(config["max_commits"]), errors)
    history: dict = {
        "engine": "native",
        "history_available": has_history(run),
        "window_days": config["days"],
        "max_commits": config["max_commits"],
        "generated_at": now_iso(),
    }
    if not has_history(run):
        history["note"] = "No local history clone; only API commit verification is available."
        history["api_commits"] = verification
        history["errors"] = errors
        run.write("history.json", history)
        return
    branch = target["default_branch"]
    commits = _review_commits(run, branch, config, history)
    seen = safe_call(
        first_seen, run, branch, default={"first": {}, "total": Counter()}, errors=errors, label="first-seen"
    )
    signals = _triage_signals(commits, verification, seen, dt.datetime.now(dt.UTC))
    diffs = _save_diffs(run, signals, config, errors)
    tags = safe_call(tags_analysis, run, int(config["max_tags"]), default=[], errors=errors, label="tags")
    heritage = (
        safe_call(swh_compare, run, target, tags, errors=errors, label="Software Heritage")
        if config.get("software_heritage")
        else None
    )
    history.update(
        {
            "default_branch": branch,
            "commits_reviewed": len(commits),
            "window_first_commit_date": commits[-1]["commit_date"] if commits else None,
            "window_last_commit_date": commits[0]["commit_date"] if commits else None,
            "verified_share": round(sum(1 for commit in commits if commit.get("verified")) / len(commits), 3)
            if commits
            else None,
            "unverified_commits": sum(1 for commit in commits if commit.get("verified") is False),
            "signals": signals[:200],
            "diffs": diffs,
            "authors_in_window": _author_rows(commits, seen),
            "tags": tags,
            "orphan_tags": [tag["tag"] for tag in tags if not tag["reachable_from_any_branch"]],
            "software_heritage": heritage,
            "force_pushes": _force_pushes(target["full_name"], errors),
            "commits": [
                {field: commit.get(field) for field in COMMIT_FIELDS} | {"files_changed": len(commit["files"])}
                for commit in commits
            ],
            "errors": errors,
        }
    )
    run.write("history.json", history)
    log(
        f"history: {len(commits)} commits, {len(signals)} signals, {len(diffs)} diffs, "
        f"{len(history['orphan_tags'])} orphan tags"
    )


if __name__ == "__main__":
    main()
