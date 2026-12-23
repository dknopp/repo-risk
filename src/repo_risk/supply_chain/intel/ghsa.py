"""GitHub advisories: the global database (incl. malware) and the repository's own."""

from __future__ import annotations

from repo_risk.core import gh_paged, safe_call
from repo_risk.supply_chain.intel.constants import GHSA_AFFECTS_BATCH, GHSA_ECO


def ghsa_project_advisories(own: list, errors: list) -> list:
    """GitHub advisories that affect the project's own packages."""
    advisories = []
    for package in own:
        ecosystem = GHSA_ECO.get(package["ecosystem"])
        if not ecosystem:
            continue
        found = safe_call(
            gh_paged,
            "/advisories",
            {"ecosystem": ecosystem, "affects": package["name"]},
            max_items=200,
            errors=errors,
            label="GHSA own",
        )
        advisories += [
            {
                "ghsa_id": advisory.get("ghsa_id"),
                "cve_id": advisory.get("cve_id"),
                "type": advisory.get("type"),
                "severity": advisory.get("severity"),
                "summary": advisory.get("summary"),
                "published_at": advisory.get("published_at"),
                "withdrawn_at": advisory.get("withdrawn_at"),
                "package": package["name"],
            }
            for advisory in found or []
        ]
    return advisories


def ghsa_malware_advisories(deps: list, own: list, errors: list) -> list:
    """GitHub malware advisories for the dependencies and the latest own versions."""
    by_ecosystem: dict = {}
    for dep in deps:
        if GHSA_ECO.get(dep["ecosystem"]):
            by_ecosystem.setdefault(GHSA_ECO[dep["ecosystem"]], []).append(f"{dep['name']}@{dep['version']}")
    for package in own:  # only the version a user would install today; older malicious releases are history
        if GHSA_ECO.get(package["ecosystem"]) and package.get("latest_version"):
            by_ecosystem.setdefault(GHSA_ECO[package["ecosystem"]], []).append(
                f"{package['name']}@{package['latest_version']}"
            )
    advisories = []
    for ecosystem, items in by_ecosystem.items():
        for start in range(0, len(items), GHSA_AFFECTS_BATCH):
            found = safe_call(
                gh_paged,
                "/advisories",
                {
                    "ecosystem": ecosystem,
                    "type": "malware",
                    "affects": ",".join(items[start : start + GHSA_AFFECTS_BATCH]),
                },
                max_items=300,
                errors=errors,
                label=f"GHSA malware {ecosystem}",
            )
            advisories += [
                {
                    "ghsa_id": advisory.get("ghsa_id"),
                    "summary": advisory.get("summary"),
                    "published_at": advisory.get("published_at"),
                    "vulnerabilities": [
                        {
                            "package": (vuln.get("package") or {}).get("name"),
                            "range": vuln.get("vulnerable_version_range"),
                        }
                        for vuln in advisory.get("vulnerabilities") or []
                    ],
                }
                for advisory in found or []
            ]
    return advisories


def published_repo_advisories(full_name: str, errors: list) -> list:
    """The security advisories the repository itself has published."""
    found = (
        safe_call(
            gh_paged,
            f"/repos/{full_name}/security-advisories",
            {"state": "published"},
            max_items=200,
            errors=errors,
            label="repo security advisories",
        )
        or []
    )
    fields = ("ghsa_id", "cve_id", "severity", "summary", "published_at", "state")
    return [{field: advisory.get(field) for field in fields} for advisory in found]
