"""The releases check: registry and release-artifact forensics for the project's own packages."""

from __future__ import annotations

from repo_risk.core import Status, own_packages, safe_call
from repo_risk.supply_chain.releases.artifacts import ReleaseContext, all_tags
from repo_risk.supply_chain.releases.constants import MAX_PACKAGES, NOTES
from repo_risk.supply_chain.releases.crates import analyze_crate
from repo_risk.supply_chain.releases.npm import analyze_npm
from repo_risk.supply_chain.releases.pypi import analyze_pypi
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool

ANALYSERS = {"npm": analyze_npm, "PyPI": analyze_pypi, "crates.io": analyze_crate}


class ReleasesTool(SelfDefinedTool):
    """Publisher, provenance and artifact-versus-git signals for npm, PyPI and crates.io releases.

    Pending review: docs/checks-review.md Decisions lists "releases + release_artifacts: Proposed"; no
    decision note registers it yet. The status is ok whenever the check completes, even if every lookup
    failed: failed lookups are only listed in `errors`. When it should be unassessable is for that review.
    """

    collector = CollectorSpec(CollectStage.INTEL)

    def __init__(self) -> None:
        super().__init__(
            "releases",
            "Registry and release-artifact forensics for the project's own npm, PyPI and crates.io packages",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Analyse each of the project's own packages."""
        release_context = ReleaseContext(context.run, {}, dict(context.config))
        release_context.tags = safe_call(all_tags, context.run, default={}, errors=release_context.errors, label="tags")
        analyses = []
        for package in own_packages(context.run)[:MAX_PACKAGES]:
            analyser = ANALYSERS.get(package["ecosystem"])
            if not analyser:
                analyses.append(
                    {
                        "ecosystem": package["ecosystem"],
                        "name": package["name"],
                        "status": "unassessable",
                        "detail": "registry forensics not implemented for this ecosystem",
                    }
                )
                continue
            analysis = safe_call(
                analyser,
                release_context,
                package,
                errors=release_context.errors,
                label=f"{package['ecosystem']} {package['name']}",
            )
            if analysis:
                analysis["confirmed_own_package"] = package.get("confirmed")
                analyses.append(analysis)
        releases_report = {
            "packages": analyses,
            "hard_gate_candidates": [
                dict(signal, package=analysis.get("name"))
                for analysis in analyses
                for signal in analysis.get("signals", [])
                if signal.get("hard_gate_candidate")
            ],
            "notes": NOTES,
        }
        results = Results(
            check=self.name, tool=SELF_DEFINED_TOOL, payload=releases_report, errors=release_context.errors
        )
        return results.finish(Status.OK)
