"""The licenses check: the project and dependency licenses, classified for commercial use."""

from __future__ import annotations

from repo_risk.core import Status, all_dependencies
from repo_risk.licenses.classify import classify_expr, dependency_rows, project_signals
from repo_risk.licenses.constants import (
    COMMERCIAL,
    MAX_ATTENTION,
    MAX_DEPENDENCY_ROWS,
    MAX_LICENSE_FILES,
    NOTES,
    RANK,
)
from repo_risk.licenses.sources import depsdev_licenses, license_files, manifest_licenses
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class LicensesTool(SelfDefinedTool):
    """repo-risk's own license classification, pending review.

    docs/checks-review.md "Decisions" lists "licenses" as "Proposed": replace it with osv-scanner --licenses and
    ScanCode LicenseDB. That is not decided; replacing it is the user's check review.
    """

    collector = CollectorSpec(CollectStage.INTEL)

    def __init__(self) -> None:
        super().__init__(
            "licenses",
            "License of the project and of every dependency (deps.dev SPDX data, GitHub detection, license-file "
            "signs), classified into commercial-use categories",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Classify the project's and dependencies' licenses."""
        run = context.run
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        errors = results.errors
        deps = all_dependencies(run)
        license_map = depsdev_licenses(deps, int(context.config["licenses"]["max_dependency_lookups"]), errors)
        rows, by_category = dependency_rows(deps, license_map)
        repo = run.read("repo.json", {}) or {}
        files = license_files(run.src)
        published = manifest_licenses(run)
        top = [file for file in files if file["top_level"]]
        primary = repo.get("license")
        if (not primary or primary == "NOASSERTION") and top and top[0]["detected"]:
            primary = top[0]["detected"][0]
        project_category = classify_expr(primary)
        runtime_counts: dict = {}
        for row in rows:
            if not row.get("dev_only"):
                runtime_counts[row["category"]] = runtime_counts.get(row["category"], 0) + 1
        results.payload = {
            "project": {
                "spdx": primary,
                "category": project_category,
                "commercial_note": COMMERCIAL[project_category],
                "github_detected": repo.get("license"),
                "license_files": files[:MAX_LICENSE_FILES],
                "published_package_licenses": published,
                "signals": project_signals(top, published, primary, project_category),
            },
            "dependency_category_counts": by_category,
            "runtime_dependency_category_counts": runtime_counts,
            "attention": [
                row
                for row in rows
                if RANK[row["category"]] >= RANK["strong_copyleft"]
                or (row["category"] == "unknown" and row["looked_up"])
            ][:MAX_ATTENTION],
            "not_looked_up": sum(1 for row in rows if not row["looked_up"]),
            "dependencies": rows[:MAX_DEPENDENCY_ROWS],
            "category_meaning": COMMERCIAL,
            "notes": NOTES,
        }
        return results.finish(Status.OK)
