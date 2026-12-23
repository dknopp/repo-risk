"""The health check: project stability and governance."""

from __future__ import annotations

import datetime as dt

from repo_risk.core import Status, has_history, parse_time, safe_call
from repo_risk.project.health.activity import activity
from repo_risk.project.health.constants import FUNDING_FILES, REPO_FIELDS, SECURITY_POLICY_FILES, TOP_CONTRIBUTORS
from repo_risk.project.health.github import (
    community_profile,
    end_of_life,
    issue_stats,
    release_cadence,
    scorecard,
    top_contributors,
)
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


def _days_since(now: dt.datetime, value: str | None) -> int | None:
    moment = parse_time(value)
    return (now - moment).days if moment else None


class HealthTool(SelfDefinedTool):
    """repo-risk's own stability and governance signals, pending review.

    docs/checks-review.md "Decisions" lists "health" as "Proposed keep", which is not a decision.
    """

    collector = CollectorSpec(CollectStage.PROJECT)

    def __init__(self) -> None:
        super().__init__(
            "health",
            "Project stability and governance: repo metadata, OpenSSF Scorecard API, release cadence, commit "
            "activity and bus factor, issue responsiveness, community files, endoflife.date and the xz "
            "precondition composite",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Collect stability and governance data."""
        run = context.run
        target = run.target
        full_name = target["full_name"]
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        errors = results.errors
        repo = run.read("repo.json", {}) or {}
        now = dt.datetime.now(dt.UTC)
        community = community_profile(full_name, errors)
        files = community.get("files") or {}
        funding_file = any((run.src / path).is_file() for path in FUNDING_FILES)
        security_md = any((run.src / path).is_file() for path in SECURITY_POLICY_FILES)
        contributors = top_contributors(full_name, errors)
        product = end_of_life(target["repo"])
        commit_activity = (
            safe_call(activity, run, target["default_branch"], errors=errors, label="activity")
            if has_history(run)
            else None
        )
        results.payload = {
            "repo": {field: repo.get(field) for field in REPO_FIELDS},
            "days_since_last_push": _days_since(now, repo.get("pushed_at")),
            "repo_age_days": _days_since(now, repo.get("created_at")),
            "releases": release_cadence(full_name, now, errors),
            "scorecard": scorecard(full_name, errors),
            "community_profile": {
                "health_percentage": community.get("health_percentage"),
                "has_code_of_conduct": bool(files.get("code_of_conduct")),
                "has_contributing": bool(files.get("contributing")),
                "has_security_policy": security_md,
                "has_funding_file": funding_file,
            },
            "contributors_all_time_top": [
                {
                    "login": contributor.get("login"),
                    "contributions": contributor.get("contributions"),
                    "type": contributor.get("type"),
                }
                for contributor in contributors[:TOP_CONTRIBUTORS]
            ],
            "contributors_sampled": len(contributors),
            "activity": commit_activity,
            "issues": issue_stats(full_name, errors),
            "end_of_life": product if isinstance(product, list) else None,
        }
        return results.finish(Status.OK)
