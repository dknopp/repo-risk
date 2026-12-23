"""The contributors check: contributor and maintainer governance signals."""

from __future__ import annotations

import datetime as dt

from repo_risk.core import HttpError, Status, gh_get
from repo_risk.project.contributors.constants import (
    HTTP_NOT_FOUND,
    LIMITATIONS,
    METHOD,
    SIGNIFICANT_COMMITS,
    SMALL_FOOTPRINT,
)
from repo_risk.project.contributors.profiles import candidates, governance_mentions, profile, public_activity
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class ContributorsTool(SelfDefinedTool):
    """repo-risk's own governance signals, pending review.

    docs/checks-review.md "Decisions" lists "packages, reputation, contributors" as "Proposed keep", which is
    not a decision.
    """

    collector = CollectorSpec(CollectStage.INTEL)

    def __init__(self) -> None:
        super().__init__(
            "contributors",
            "Contributor and maintainer governance signals from public GitHub account data (data-minimised: no "
            "bios, locations or emails)",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Profile the project's significant contributors."""
        run = context.run
        config = context.config["contributors"]
        full_name = run.target["full_name"]
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        errors = results.errors
        history = run.read("history.json", {}) or {}
        governance = governance_mentions(run)
        found, flagged_by_login = candidates(history, run.read("health.json", {}) or {}, governance)
        taggers = {tag.get("tagger") for tag in history.get("tags") or [] if tag.get("tagger")}
        ranked = sorted(found.items(), key=lambda item: (-flagged_by_login[item[0]], -item[1]["commits_in_window"]))
        now = dt.datetime.now(dt.UTC)
        rows = []
        for login, candidate in ranked[: int(config["max_profiles"])]:
            row = {
                "login": login,
                "relationship": sorted(candidate["reasons"]),
                "commits_in_window": candidate["commits_in_window"],
                "flagged_commits_in_window": flagged_by_login[login],
                "first_commit_here": candidate["first_commit_here"],
                "governance_files": governance.get(login.lower(), []),
                "flags": [],
            }
            try:
                user = gh_get(f"/users/{login}")
            except HttpError as error:
                if error.status == HTTP_NOT_FOUND:
                    row["account_exists"] = False
                    row["flags"].append("account no longer exists (deleted or suspended)")
                    rows.append(row)
                    continue
                errors.append(f"user {login}: {error}")
                continue
            profile(row, user, candidate, now)
            orgs = public_activity(row, login, full_name)
            if (
                (user.get("public_repos") or 0) <= SMALL_FOOTPRINT
                and (user.get("followers") or 0) <= SMALL_FOOTPRINT
                and not orgs
                and (candidate["commits_in_window"] >= SIGNIFICANT_COMMITS or flagged_by_login[login])
            ):
                row["flags"].append("very small public footprint for an account with significant or sensitive changes")
            if login in taggers:
                row["created_release_tags"] = True
            rows.append(row)
        results.payload = {
            "profiles": rows,
            "candidates_considered": len(found),
            "method": METHOD,
            "limitations": LIMITATIONS,
        }
        return results.finish(Status.OK)
