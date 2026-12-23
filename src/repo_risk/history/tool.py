"""The history check: commit, tag and history forensics from the bare clone, GitHub and Software Heritage."""

from __future__ import annotations

import datetime as dt
from collections import Counter

from repo_risk.core import Status, has_history, log, now_iso, safe_call
from repo_risk.history.constants import COMMIT_FIELDS
from repo_risk.history.github import api_verification, force_pushes
from repo_risk.history.gitlog import first_seen, review_commits, save_diffs
from repo_risk.history.tags import swh_compare, tags_analysis
from repo_risk.history.triage import author_rows, triage_signals
from repo_risk.tools import CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool
from repo_risk.tools.results import SELF_DEFINED_TOOL


class HistoryTool(SelfDefinedTool):
    """repo-risk's own forensics, pending review.

    docs/checks-review.md "Decisions" lists "history + history_tags" as "Proposed keep", which is not a decision.

    Without a history clone the status is failed (the commit history could not be assessed), but the payload's
    api_commits stays usable as partial evidence.
    """

    collector = CollectorSpec(CollectStage.SOURCE)

    def __init__(self) -> None:
        super().__init__(
            "history",
            "Commit, tag and history forensics: sensitive-path triage, signing and date anomalies, orphan tags, "
            "Software Heritage tag and branch comparison, GitHub force pushes",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Collect commit, tag and history signals."""
        run = context.run
        config = context.config["history"]
        target = run.target
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        errors = results.errors
        verification = api_verification(target["full_name"], int(config["max_commits"]), errors)
        history: dict = {
            "engine": "native",
            "history_available": has_history(run),
            "window_days": config["days"],
            "max_commits": config["max_commits"],
            "generated_at": now_iso(),
        }
        results.payload = history
        if not has_history(run):
            history["note"] = "No local history clone; only API commit verification is available."
            history["api_commits"] = verification
            return results.finish(Status.FAILED)
        branch = target["default_branch"]
        commits = review_commits(run, branch, config, history)
        seen = safe_call(
            first_seen, run, branch, default={"first": {}, "total": Counter()}, errors=errors, label="first-seen"
        )
        signals = triage_signals(commits, verification, seen, dt.datetime.now(dt.UTC))
        diffs = save_diffs(run, signals, config, errors)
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
                "authors_in_window": author_rows(commits, seen),
                "tags": tags,
                "orphan_tags": [tag["tag"] for tag in tags if not tag["reachable_from_any_branch"]],
                "software_heritage": heritage,
                "force_pushes": force_pushes(target["full_name"], errors),
                "commits": [
                    {field: commit.get(field) for field in COMMIT_FIELDS} | {"files_changed": len(commit["files"])}
                    for commit in commits
                ],
            }
        )
        results.artifacts = [diff["file"] for diff in diffs]
        log(
            f"history: {len(commits)} commits, {len(signals)} signals, {len(diffs)} diffs, "
            f"{len(history['orphan_tags'])} orphan tags"
        )
        return results.finish(Status.OK)
