"""Parsing of the history clone's git log, and the diffs of the riskiest commits."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from repo_risk.core import Run, git, safe_call
from repo_risk.history.constants import FS, LOG_FIELDS, MIN_REVIEWED_COMMITS, NAME_STATUS_FIELDS, RS


def parse_commit(chunk: str) -> dict | None:
    """One commit of read_log's output, or None when the header is incomplete."""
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
            commit = parse_commit(chunk.strip("\n"))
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


def save_diffs(run: Run, signals: list, config: Mapping[str, Any], errors: list) -> list:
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


def review_commits(run: Run, branch: str, config: Mapping[str, Any], history: dict) -> list:
    """The commits in the review window, widened when the project is quiet (noted in history)."""
    commits = read_log(run, branch, int(config["max_commits"]), int(config["days"]))
    min_commits = min(MIN_REVIEWED_COMMITS, int(config["max_commits"]))
    if len(commits) < min_commits:  # quiet project: review the last N commits regardless of age
        commits = read_log(run, branch, min_commits, None)
        history["window_extended"] = (
            f"fewer than {min_commits} commits in {config['days']} days; reviewed the last {len(commits)} commits"
        )
    return commits
