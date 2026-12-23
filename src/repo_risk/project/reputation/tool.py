"""The reputation check: online reports and discussion about the project."""

from __future__ import annotations

import os

from repo_risk.core import Status, safe_call
from repo_risk.project.reputation.constants import CONCERN_TERMS, NOTES, STACKEXCHANGE_SITES
from repo_risk.project.reputation.search import brave_hits, hacker_news_hits, issue_search, stackexchange
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class ReputationTool(SelfDefinedTool):
    """repo-risk's own collection of online reports, pending review.

    docs/checks-review.md "Decisions" lists "packages, reputation, contributors" as "Proposed keep", which is
    not a decision.
    """

    collector = CollectorSpec(CollectStage.INTEL)

    def __init__(self) -> None:
        super().__init__(
            "reputation",
            "Online reports and discussion: Hacker News (Algolia), Stack Exchange, in-repo GitHub issue search for "
            "concern terms, optional Brave Search",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Collect online reports and discussion, unless the configuration turns the check off."""
        run = context.run
        settings = context.config["reputation"]
        target = run.target
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        errors = results.errors
        if not settings.get("enabled", True):
            results.payload = {"enabled": False}
            return results.finish(Status.DISABLED)
        full_name, name = target["full_name"], target["repo"]
        package_names = sorted(
            {package["name"] for package in (run.read("packages.json", {}) or {}).get("own_packages", [])}
        )
        reputation: dict = {
            "search_terms": sorted({full_name, name, *package_names}),
            "hacker_news": [],
            "stack_exchange": [],
            "github_issues": [],
            "brave": [],
        }
        if settings.get("hacker_news", True):
            reputation["hacker_news"] = hacker_news_hits(full_name, name, package_names, errors)
        if settings.get("stack_exchange", True):
            for site in STACKEXCHANGE_SITES:
                reputation["stack_exchange"] += [
                    dict(question, site=site)
                    for question in safe_call(stackexchange, name, site, errors=errors, label="Stack Exchange") or []
                ]
        if settings.get("github_issue_search", True):
            reputation["github_issues"] = (
                safe_call(issue_search, full_name, errors=errors, label="GitHub issue search") or []
            )
        key = os.environ.get(context.config["keys_env"].get("brave", "BRAVE_API_KEY"))
        if key:
            reputation["brave"] = brave_hits(settings, key, full_name, name, errors)
        reputation["concern_terms"] = CONCERN_TERMS
        reputation["agent_web_search_recommended"] = bool(settings.get("agent_web_search", True))
        reputation["notes"] = NOTES
        results.payload = reputation
        return results.finish(Status.OK)
