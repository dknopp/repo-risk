"""deep_scan's history steps: the full clone, Betterleaks over it and the tree, and local signature checks."""

from __future__ import annotations

import json
from collections import Counter

from repo_risk.core import Status, gh_paged, http_request, safe_call
from repo_risk.deep.sandbox import CONTAINER_DIR, read_egress_log
from repo_risk.deep.scan.base import SandboxedStep, SelfDefinedStep
from repo_risk.deep.scan.constants import BETTERLEAKS, FULL_CLONE, GIT, GIT_CLONE_ARGS, LEAKS_REPORT_ARGS
from repo_risk.deep.scan.context import Deep, raw
from repo_risk.deep.scan.summaries import brief, summarise_leaks
from repo_risk.tools import Results


class FullCloneStep(SandboxedStep):
    """Clone the full history into a container volume; deep.repo is the volume when both runs succeeded."""

    label = "full clone"
    config_key = "full_clone"

    def __init__(self) -> None:
        super().__init__(
            "full_clone", "The full git history, cloned into a container volume", long_running=True, sources=(GIT,)
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """Clone over the github egress lane, then measure the clone."""
        target = deep.run.target
        volume = deep.sandbox.volume("fullclone")  # git needs chmod, which Windows bind mounts refuse
        url = f"https://github.com/{target['owner']}/{target['repo']}.git"
        env = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }
        with deep.sandbox.egress(["github"], "clone") as egress_log:
            record = deep.sandbox.run_tool(
                "full-clone",
                "tools",
                ["sh", "-c", 'rm -rf "$0" && exec "$@"', FULL_CLONE, *GIT_CLONE_ARGS, url, FULL_CLONE],
                mounts=[(volume, "/home/scanner", "rw")],
                network="egress",
                env=env,
                timeout=int(deep.deep.get("clone_timeout_seconds", 1800)),
            )
        size_script = (
            f"du -sb {FULL_CLONE} | cut -f1; git --git-dir={FULL_CLONE} -c safe.directory='*' rev-list --all --count"
        )
        size = deep.sandbox.run_tool(
            "full-clone-info",
            "tools",
            ["sh", "-c", size_script],
            mounts=[(volume, "/home/scanner", "ro")],
            timeout=300,
        )
        numbers = raw(deep.run, size).split()
        results.payload["full_clone"] = {
            **brief(record),
            "bytes": int(numbers[0]) if numbers and numbers[0].isdigit() else None,
            "commits": int(numbers[1]) if len(numbers) > 1 and numbers[1].isdigit() else None,
            "storage": "container volume (removed after the run)",
            "egress": read_egress_log(egress_log),
        }
        deep.repo = volume if record["status"] == Status.OK and size["status"] == Status.OK else None


class BetterleaksStep(SandboxedStep):
    """Betterleaks over the full history (when cloned) and the source tree."""

    label = "betterleaks"
    config_key = "betterleaks"

    def __init__(self) -> None:
        super().__init__(
            "betterleaks", "Secrets across the git history and the tree (redacted)", True, sources=(BETTERLEAKS,)
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """Scan the history volume, then the tree."""
        summary = {}
        if deep.repo:
            record = deep.sandbox.run_tool(
                "betterleaks-history",
                "tools",
                ["betterleaks", "git", FULL_CLONE, "--log-opts=--all", *LEAKS_REPORT_ARGS],
                mounts=[(deep.repo, "/home/scanner", "ro")],
                workdir="/tmp",
                timeout=deep.timeout,
            )
            summary["history"] = {**brief(record), "findings": summarise_leaks(deep.output(record))}
        record = deep.sandbox.run_tool(
            "betterleaks-tree",
            "tools",
            ["betterleaks", "dir", "/src", *LEAKS_REPORT_ARGS],
            mounts=deep.src_mount,
            workdir="/tmp",
            timeout=deep.timeout,
        )
        summary["tree"] = {**brief(record), "findings": summarise_leaks(deep.output(record))}
        results.payload["betterleaks"] = summary


def _published_keys(logins: list[str]) -> dict:
    keys: dict = {}
    for login in logins:
        gpg = safe_call(gh_paged, f"/users/{login}/gpg_keys", max_items=50, default=[]) or []
        ssh = safe_call(gh_paged, f"/users/{login}/ssh_signing_keys", max_items=50, default=[]) or []
        keys[login] = {
            "gpg": [key["raw_key"] for key in gpg if key.get("raw_key")],
            "ssh": [key["key"] for key in ssh if key.get("key")],
        }
    web_flow = safe_call(http_request, "https://github.com/web-flow.gpg", raw=True, default=None)
    if web_flow:
        key_text = web_flow.decode("utf-8", "replace") if isinstance(web_flow, bytes) else str(web_flow)
        keys["web-flow"] = {"gpg": [key_text], "ssh": []}
    return keys


class SigverifyStep(SelfDefinedStep):
    """Check commit signatures locally against the keys each author publishes on GitHub.

    The engine is repo-risk's own container/inner/sigverify.py, so this step is self-defined.
    """

    label = "sigverify"
    config_key = "sigverify"

    def __init__(self) -> None:
        super().__init__(
            "sigverify",
            "Commit signatures checked locally against GitHub-published keys",
            long_running=True,
            requires_sandbox=True,
            decision=None,
        )

    def enabled(self, deep: Deep) -> bool:
        """Only with a full clone, and when switched on."""
        return bool(deep.repo) and deep.enabled("sigverify")

    def scan(self, deep: Deep, results: Results) -> None:
        """Fetch the authors' published keys, then verify in the sandbox."""
        history = deep.run.read("history.json", {}) or {}
        commits = [
            {
                "sha": commit["sha"],
                "author_login": commit.get("author_login"),
                "github_verified": commit.get("verified"),
            }
            for commit in history.get("commits") or []
        ][: int(deep.deep.get("max_sigverify_commits", 300))]
        authors = Counter(commit["author_login"] for commit in commits if commit.get("author_login"))
        keys = _published_keys([login for login, _ in authors.most_common(40)])
        job_dir = deep.work / "sigverify"
        job_dir.mkdir(parents=True, exist_ok=True)
        (job_dir / "job.json").write_text(json.dumps({"commits": commits, "keys": keys}), encoding="utf-8")
        record = deep.sandbox.run_tool(
            "sigverify",
            "tools",
            ["python", "-I", "/inner/sigverify.py"],
            mounts=[
                (deep.repo, "/home/scanner", "ro"),
                (job_dir, "/in", "ro"),
                (CONTAINER_DIR / "inner", "/inner", "ro"),
            ],
            timeout=deep.timeout,
        )
        report = deep.output(record) or {}
        outcomes = report.get("results") or []
        signed = [outcome for outcome in outcomes if outcome.get("status") == "signed"]

        def github_verified(outcome: dict) -> bool:
            return str(outcome.get("github_verified")).lower() == "true"

        results.payload["sigverify"] = {
            **brief(record),
            "commits_checked": len(outcomes),
            "signed": len(signed),
            "unsigned": sum(outcome.get("status") == "unsigned" for outcome in outcomes),
            "keys_loaded": {"gpg": report.get("gpg_keys_loaded"), "ssh": report.get("ssh_keys_loaded")},
            "authors_with_published_keys": sorted(
                login for login, found in keys.items() if found["gpg"] or found["ssh"]
            ),
            "github_verified_but_not_locally": [
                outcome for outcome in signed if github_verified(outcome) and outcome.get("local_verified") is False
            ][:50],
            "locally_verified_but_not_github": [
                outcome for outcome in signed if not github_verified(outcome) and outcome.get("local_verified")
            ][:50],
            "signed_by_other_account": [outcome for outcome in signed if outcome.get("signed_by_other_account")][:50],
            "note": "Local verification uses keys currently published on each author's GitHub account; a key the "
            "author later removed makes an old signature unverifiable locally without implying forgery.",
        }
