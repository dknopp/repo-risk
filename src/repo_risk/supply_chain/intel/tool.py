"""The intel check: published vulnerabilities and known-malware intelligence."""

from __future__ import annotations

from repo_risk.core import Status, all_dependencies, own_packages
from repo_risk.supply_chain.intel.constants import NOTES
from repo_risk.supply_chain.intel.ghsa import (
    ghsa_malware_advisories,
    ghsa_project_advisories,
    published_repo_advisories,
)
from repo_risk.supply_chain.intel.osv import dependency_hits, osv_ids, own_package_hits, vulnerability_details
from repo_risk.supply_chain.intel.signals import classify_malware, mark_exploitation, socket_alerts
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class IntelTool(SelfDefinedTool):
    """Advisories and malware records for the dependencies, the project's packages and its commit.

    Pending review: docs/checks-review.md Decisions lists "intel: Proposed"; no decision note registers it
    yet. The status is ok whenever the check completes, even if every lookup (OSV included) failed: failed
    lookups are only listed in `errors`. When it should be unassessable is for that review.
    """

    collector = CollectorSpec(CollectStage.INTEL)

    def __init__(self) -> None:
        super().__init__(
            "intel",
            "Published vulnerabilities and known-malware intelligence (OSV.dev, GitHub advisories, CISA KEV, "
            "FIRST EPSS, Socket)",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Collect vulnerability and malware intelligence."""
        run = context.run
        config = context.config
        target = run.target
        errors: list = []
        deps = all_dependencies(run)
        own = own_packages(run)
        all_ids: dict = {}
        dep_hits = dependency_hits(deps, errors, all_ids)
        own_hits = own_package_hits(own, errors, all_ids)
        commit_ids = osv_ids({"commit": target["sha"]}, errors, "OSV commit")
        for vuln_id in commit_ids:
            all_ids.setdefault(vuln_id, None)
        details = vulnerability_details(all_ids, int(config["intel"]["max_vuln_details"]), errors)
        ghsa_own = ghsa_project_advisories(own, errors)
        ghsa_malware = ghsa_malware_advisories(deps, own, errors)
        repo_advisories = published_repo_advisories(target["full_name"], errors)
        cves = sorted(
            {
                alias
                for detail in details.values()
                for alias in [*detail["aliases"], detail["id"]]
                if str(alias).startswith("CVE-")
            }
            | {advisory["cve_id"] for advisory in ghsa_own + repo_advisories if advisory.get("cve_id")}
        )
        kev = mark_exploitation(config, details, cves, errors)
        socket = socket_alerts(config, deps, errors)
        malware_hits, historical_malware = classify_malware(details, dep_hits, own_hits, ghsa_own, ghsa_malware)
        severity_counts: dict = {}
        for hit in dep_hits:
            for vuln_id in hit["vuln_ids"]:
                severity = details.get(vuln_id, {}).get("severity", "unknown")
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
        intel = {
            "dependencies_checked": len(deps),
            "vulnerable_dependencies": dep_hits,
            "own_package_vulnerabilities": own_hits,
            "commit_vulnerabilities": commit_ids,
            "vulnerability_details": details,
            "github_advisories_for_project": ghsa_own,
            "repo_security_advisories": repo_advisories,
            "malware_hits": malware_hits,
            "historical_malware_in_project": historical_malware,
            "kev_cves": sorted(kev),
            "dependency_vuln_severity_counts": severity_counts,
            "socket": socket,
            "notes": NOTES,
        }
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL, payload=intel, errors=errors)
        return results.finish(Status.OK)
