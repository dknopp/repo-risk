"""The packages check: the project's own published packages, with deps.dev data."""

from __future__ import annotations

from repo_risk.core import Status, safe_call
from repo_risk.supply_chain.packages.constants import MAX_OWN_PACKAGES, NOTES, OTHER_PACKAGES_NOTE
from repo_risk.supply_chain.packages.depsdev import (
    depsdev,
    describe_package,
    linked_own_packages,
    linked_packages,
    manifest_packages,
    quote,
)
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class PackagesTool(SelfDefinedTool):
    """The packages this repository publishes, confirmed against the registries, and their dependency graphs.

    Pending review: docs/checks-review.md Decisions lists packages as 'Proposed keep'; no decision note
    registers it yet. The status is ok whenever the check completes, even if every lookup failed: failed
    lookups are only listed in `errors`. When it should be unassessable is for that review.
    """

    collector = CollectorSpec(CollectStage.PROJECT)

    def __init__(self) -> None:
        super().__init__(
            "packages", "The project's own published packages, with deps.dev data and dependency graphs", decision=None
        )

    def run(self, context: RunContext) -> Results:
        """Identify the project's own packages."""
        run = context.run
        target = run.target
        errors: list = []
        full_name = target["full_name"]
        key = quote(f"github.com/{full_name}")
        project = safe_call(depsdev, f"/projects/{key}", errors=errors, label="deps.dev project")
        linked = linked_packages(key, errors)
        candidates = (run.read("dependencies.json", {}) or {}).get("own_package_candidates") or []
        own = manifest_packages(candidates, full_name, linked) or linked_own_packages(
            linked, full_name, target["repo"].lower()
        )
        third_party = [
            f"{system}:{name}" for (system, name) in linked if (system, name) not in own and ">" not in (name or "")
        ]
        packages = []
        graph_deps: dict = {}
        ranked = sorted(own.items(), key=lambda item: (not item[1].get("confirmed"), item[0][1]))
        for (system, name), package in ranked[:MAX_OWN_PACKAGES]:
            if describe_package(system, name, package, graph_deps, errors):
                packages.append(package)
        packages_report = {
            "depsdev_project": project,
            "scorecard_from_depsdev": (project or {}).get("scorecard"),
            "own_packages": packages,
            "other_packages_claiming_this_repo": {
                "count": len(third_party),
                "examples": sorted(third_party)[:25],
                "note": OTHER_PACKAGES_NOTE,
            },
            "resolved_graph_dependencies": sorted(
                graph_deps.values(), key=lambda dep: (dep["ecosystem"], dep["name"] or "")
            ),
            "notes": NOTES,
        }
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL, payload=packages_report, errors=errors)
        return results.finish(Status.OK)
