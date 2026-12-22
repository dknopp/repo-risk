"""Phase 0: resolve the target and fetch it as inert data.

- Source: the codeload tar.gz of one commit, extracted with safe_extract (no symlinks,
  no traversal, no executable bits). Nothing in it is ever run.
- History: an optional bare, blobless clone made with hooks, LFS, submodules, credential
  helpers and user/system git config all disabled. A bare clone has no working tree,
  so checkout-time attacks (e.g. CVE-2024-32002 class) do not apply.

Usage: python -I acquire.py <github-url|owner/repo> [--ref REF] [--run-dir DIR]
Prints the run directory as JSON on stdout.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    HttpError,
    Run,
    download,
    gh_get,
    hardened_git_env,
    hardened_git_flags,
    load_config,
    log,
    now_iso,
    parse_github,
    safe_call,
)
from extract import safe_extract  # noqa: E402

KEEP_REPO_FIELDS = (
    "full_name",
    "html_url",
    "description",
    "homepage",
    "created_at",
    "updated_at",
    "pushed_at",
    "size",
    "stargazers_count",
    "watchers_count",
    "forks_count",
    "open_issues_count",
    "language",
    "archived",
    "disabled",
    "fork",
    "is_template",
    "visibility",
    "default_branch",
    "topics",
    "has_issues",
    "has_discussions",
    "subscribers_count",
    "network_count",
)


def _repo_info(meta: dict) -> dict:
    repo_info = {field: meta.get(field) for field in KEEP_REPO_FIELDS}
    repo_info["owner"] = {"login": meta["owner"]["login"], "type": meta["owner"]["type"]}
    repo_info["license"] = (meta.get("license") or {}).get("spdx_id")
    if meta.get("parent"):
        repo_info["parent"] = meta["parent"].get("full_name")
    if meta.get("source"):
        repo_info["source"] = meta["source"].get("full_name")
    return repo_info


def _resolve_target(meta: dict, requested_ref: str | None, run: Run, errors: list) -> dict:
    owner, repo = meta["owner"]["login"], meta["name"]
    default_branch = meta["default_branch"]
    head = safe_call(
        gh_get, f"/repos/{owner}/{repo}/commits/{default_branch}", errors=errors, label="default branch head"
    )
    default_sha = head["sha"] if head else None
    latest_release = safe_call(gh_get, f"/repos/{owner}/{repo}/releases/latest", errors=None, label="latest release")
    ref, ref_type = requested_ref, "explicit"
    if not ref:
        if latest_release and latest_release.get("tag_name"):
            ref, ref_type = latest_release["tag_name"], "latest_release"
        else:
            ref, ref_type = default_branch, "default_branch"
    if ref == default_branch and default_sha:
        sha = default_sha
    else:
        sha = gh_get(f"/repos/{owner}/{repo}/commits/{ref}")["sha"]
    return {
        "owner": owner,
        "repo": repo,
        "full_name": f"{owner}/{repo}",
        "html_url": meta["html_url"],
        "clone_url": f"https://github.com/{owner}/{repo}.git",
        "ref": ref,
        "ref_type": ref_type,
        "sha": sha,
        "default_branch": default_branch,
        "default_branch_sha": default_sha,
        "latest_release": {"tag": latest_release.get("tag_name"), "published_at": latest_release.get("published_at")}
        if latest_release
        else None,
        "scanned_at": now_iso(),
        "run_dir": str(run.root),
    }


def _fetch_source(run: Run, target: dict, config: dict, errors: list) -> dict:
    """The codeload archive of the commit, extracted as data only."""
    owner, repo, sha = target["owner"], target["repo"], target["sha"]
    archive = run.tmp_dir / "source.tar.gz"
    max_bytes = int(config["acquire"]["max_archive_mb"]) << 20
    log(f"downloading source archive for {owner}/{repo}@{sha[:12]}")
    try:
        download(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}", archive, max_bytes)
        extracted = safe_extract(archive, run.src, strip_components=1)
        archive.unlink()
    except (HttpError, OSError, ValueError) as error:
        errors.append(f"source archive: {error}")
        return {"ok": False, "error": str(error)}
    return {"ok": True, "commit": sha, **extracted}


def _clone_history(run: Run, target: dict, config: dict, errors: list) -> dict:
    """A bare, blobless, hardened clone of the history."""
    if not config["acquire"].get("history_clone", True):
        return {"ok": False, "error": "disabled by config"}
    log("cloning history (bare, blobless, hooks/LFS/submodules disabled)")
    command = [
        "git",
        *hardened_git_flags(run),
        "clone",
        "--bare",
        "--filter=blob:none",
        "--quiet",
        "--",
        target["clone_url"],
        str(run.git),
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=int(config["acquire"]["history_clone_timeout_seconds"]),
            env=hardened_git_env(run),
            cwd=run.tmp_dir,
            check=False,
        )
    except subprocess.TimeoutExpired:
        errors.append("history clone timed out")
        return {"ok": False, "error": "clone timed out"}
    ok = completed.returncode == 0
    if not ok:
        errors.append("history clone failed")
    return {
        "ok": ok,
        "error": None if ok else completed.stderr.decode("utf-8", "replace")[:500],
        "partial_clone": True,
    }


def main() -> None:
    """Resolve the target, fetch its source and history, and print the run directory as JSON."""
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--ref", help="tag, branch or commit to scan (default: latest release, else default branch)")
    parser.add_argument("--run-dir")
    args = parser.parse_args()
    config = load_config()
    owner, repo = parse_github(args.target)
    meta = gh_get(f"/repos/{owner}/{repo}")
    owner, repo = meta["owner"]["login"], meta["name"]  # follow renames
    if args.run_dir:
        run_dir = args.run_dir
    else:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        run_dir = Path(config["workdir"]).expanduser() / f"{owner}__{repo}__{stamp}"
    run = Run.create(run_dir)
    errors: list[str] = []
    run.write("repo.json", _repo_info(meta))
    target = _resolve_target(meta, args.ref, run, errors)
    run.write("target.json", target)
    acquired: dict = {
        "source": _fetch_source(run, target, config, errors),
        "history": _clone_history(run, target, config, errors),
        "errors": errors,
    }
    run.write("acquire.json", acquired)
    print(
        json.dumps(
            {
                "run_dir": str(run.root),
                "target": target["full_name"],
                "ref": target["ref"],
                "sha": target["sha"],
                "source_ok": bool(acquired["source"] and acquired["source"].get("ok")),
                "history_ok": bool(acquired["history"] and acquired["history"].get("ok")),
                "errors": errors,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
