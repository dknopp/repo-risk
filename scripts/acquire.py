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
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, gh, hardened_git_env, hardened_git_flags, load_config, log, now_iso,  # noqa: E402
                    parse_github, safe_call, safe_extract, download, write_json, HttpError)

KEEP_REPO_FIELDS = (
    "full_name", "html_url", "description", "homepage", "created_at", "updated_at", "pushed_at",
    "size", "stargazers_count", "watchers_count", "forks_count", "open_issues_count", "language",
    "archived", "disabled", "fork", "is_template", "visibility", "default_branch", "topics",
    "has_issues", "has_discussions", "subscribers_count", "network_count",
)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--ref", help="tag, branch or commit to scan (default: latest release, else default branch)")
    ap.add_argument("--run-dir")
    a = ap.parse_args()
    cfg = load_config()

    owner, repo = parse_github(a.target)
    meta = gh(f"/repos/{owner}/{repo}")
    owner, repo = meta["owner"]["login"], meta["name"]  # follow renames
    if a.run_dir:
        run_dir = a.run_dir
    else:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        run_dir = os.path.join(os.path.expanduser(cfg["workdir"]), f"{owner}__{repo}__{stamp}")
    run = Run(run_dir).ensure()
    errors: list[str] = []

    repo_info = {k: meta.get(k) for k in KEEP_REPO_FIELDS}
    repo_info["owner"] = {"login": meta["owner"]["login"], "type": meta["owner"]["type"]}
    repo_info["license"] = (meta.get("license") or {}).get("spdx_id")
    if meta.get("parent"):
        repo_info["parent"] = meta["parent"].get("full_name")
    if meta.get("source"):
        repo_info["source"] = meta["source"].get("full_name")
    run.write("repo.json", repo_info)

    default_branch = meta["default_branch"]
    head = safe_call(gh, f"/repos/{owner}/{repo}/commits/{default_branch}", errors=errors, label="default branch head")
    default_sha = head["sha"] if head else None

    latest_release = safe_call(gh, f"/repos/{owner}/{repo}/releases/latest", errors=None, label="latest release")
    ref, ref_type = a.ref, "explicit"
    if not ref:
        if latest_release and latest_release.get("tag_name"):
            ref, ref_type = latest_release["tag_name"], "latest_release"
        else:
            ref, ref_type = default_branch, "default_branch"
    if ref == default_branch and default_sha:
        sha = default_sha
    else:
        c = gh(f"/repos/{owner}/{repo}/commits/{ref}")
        sha = c["sha"]

    target = {
        "owner": owner, "repo": repo, "full_name": f"{owner}/{repo}",
        "html_url": meta["html_url"], "clone_url": f"https://github.com/{owner}/{repo}.git",
        "ref": ref, "ref_type": ref_type, "sha": sha,
        "default_branch": default_branch, "default_branch_sha": default_sha,
        "latest_release": {"tag": latest_release.get("tag_name"), "published_at": latest_release.get("published_at")}
        if latest_release else None,
        "scanned_at": now_iso(), "run_dir": run.root,
    }
    run.write("target.json", target)

    # ---- source archive (data only)
    acq: dict = {"source": None, "history": None}
    archive = os.path.join(run.tmp, "source.tar.gz")
    max_bytes = int(cfg["acquire"]["max_archive_mb"]) << 20
    log(f"downloading source archive for {owner}/{repo}@{sha[:12]}")
    try:
        download(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}", archive, max_bytes)
        rep = safe_extract(archive, run.src, strip_components=1)
        acq["source"] = {"ok": True, "commit": sha, **rep}
        os.remove(archive)
    except (HttpError, OSError, ValueError) as e:
        acq["source"] = {"ok": False, "error": str(e)}
        errors.append(f"source archive: {e}")

    # ---- history: bare, blobless, hardened
    if cfg["acquire"].get("history_clone", True):
        log("cloning history (bare, blobless, hooks/LFS/submodules disabled)")
        cmd = ["git", *hardened_git_flags(run), "clone", "--bare", "--filter=blob:none", "--quiet",
               "--", target["clone_url"], run.git]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=int(cfg["acquire"]["history_clone_timeout_seconds"]),
                               env=hardened_git_env(run), cwd=run.tmp)
            ok = r.returncode == 0
            acq["history"] = {"ok": ok, "error": None if ok else r.stderr.decode("utf-8", "replace")[:500],
                              "partial_clone": True}
            if not ok:
                errors.append("history clone failed")
        except subprocess.TimeoutExpired:
            acq["history"] = {"ok": False, "error": "clone timed out"}
            errors.append("history clone timed out")
    else:
        acq["history"] = {"ok": False, "error": "disabled by config"}

    acq["errors"] = errors
    run.write("acquire.json", acq)
    print(json.dumps({"run_dir": run.root, "target": target["full_name"], "ref": ref, "sha": sha,
                      "source_ok": bool(acq["source"] and acq["source"].get("ok")),
                      "history_ok": bool(acq["history"] and acq["history"].get("ok")),
                      "errors": errors}, indent=2))


if __name__ == "__main__":
    main()
