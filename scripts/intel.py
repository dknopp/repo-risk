"""Checkpoint A data: published vulnerabilities and known-malware intelligence.

Sources (no key needed): OSV.dev (incl. MAL- malicious-package records from
ossf/malicious-packages), GitHub global advisories (reviewed + type=malware),
the repo's own published security advisories, CISA KEV, FIRST EPSS.
Optional with a key: Socket.dev package alerts.

Usage: python -I intel.py <run_dir>
"""

from __future__ import annotations

import base64
import math
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    all_dependencies,
    gh_paged,
    http_request,
    load_config,
    log,
    main_guard,
    own_packages,
    run_from_argv,
    safe_call,
)

OSV = "https://api.osv.dev/v1"
GHSA_ECO = {
    "npm": "npm",
    "PyPI": "pip",
    "crates.io": "rust",
    "Go": "go",
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "rubygems",
    "Packagist": "composer",
    "Pub": "pub",
    "Hex": "erlang",
    "GitHub Actions": "actions",
}
PURL_TYPE = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "cargo",
    "Go": "golang",
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "gem",
    "Packagist": "composer",
}
OSV_BATCH, GHSA_AFFECTS_BATCH, EPSS_BATCH = 900, 40, 100
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# ---------------------------------------------------------------- CVSS v3.x base score (FIRST spec)
_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
# severity label thresholds (CVSS qualitative scale)
CRITICAL_FROM, HIGH_FROM, MEDIUM_FROM = 9, 7, 4


def _roundup(value: float) -> float:
    scaled = round(value * 100000)
    return scaled / 100000.0 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score of a vector string, or None when it does not parse."""
    weights = _CVSS_WEIGHTS
    try:
        metrics = dict(part.split(":") for part in vector.split("/")[1:])
        unchanged = metrics["S"] == "U"
        privileges = {"N": 0.85, "L": 0.62 if unchanged else 0.68, "H": 0.27 if unchanged else 0.5}[metrics["PR"]]
        iss = 1 - (
            (1 - weights["C"][metrics["C"]]) * (1 - weights["I"][metrics["I"]]) * (1 - weights["A"][metrics["A"]])
        )
        impact = 6.42 * iss if unchanged else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploitability = (
            8.22
            * weights["AV"][metrics["AV"]]
            * weights["AC"][metrics["AC"]]
            * privileges
            * weights["UI"][metrics["UI"]]
        )
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    if unchanged:
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def severity_label(score: float | None) -> str:
    """The qualitative severity of a CVSS score."""
    if score is None:
        return "unknown"
    if score >= CRITICAL_FROM:
        return "critical"
    if score >= HIGH_FROM:
        return "high"
    if score >= MEDIUM_FROM:
        return "medium"
    return "low" if score > 0 else "none"


def summarize_vuln(vuln: dict, package: tuple | None = None) -> dict:
    """The fields of an OSV record the report uses, with severity and fixed versions for package."""
    severities = vuln.get("severity") or []
    vector = next((entry.get("score") for entry in severities if entry.get("type") == "CVSS_V3"), None)
    vector4 = next((entry.get("score") for entry in severities if entry.get("type") == "CVSS_V4"), None)
    score = cvss3_score(vector) if vector else None
    db_severity = ((vuln.get("database_specific") or {}).get("severity") or "").lower() or None
    label = (
        severity_label(score)
        if score is not None
        else ({"moderate": "medium"}.get(db_severity, db_severity) or "unknown")
    )
    fixed = [
        event["fixed"]
        for affected in vuln.get("affected") or []
        if not package
        or ((affected.get("package") or {}).get("ecosystem"), (affected.get("package") or {}).get("name")) == package
        for version_range in affected.get("ranges") or []
        for event in version_range.get("events") or []
        if "fixed" in event
    ]
    return {
        "id": vuln.get("id"),
        "summary": (vuln.get("summary") or (vuln.get("details") or "")[:240]).strip(),
        "aliases": vuln.get("aliases") or [],
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "withdrawn": vuln.get("withdrawn"),
        "cvss3_vector": vector,
        "cvss4_vector": vector4,
        "cvss3_score": score,
        "severity": label,
        "fixed_versions": sorted(set(fixed))[:10],
        "is_malware": str(vuln.get("id", "")).startswith("MAL-")
        or "malicious" in (vuln.get("summary") or "").lower()[:80],
        "references": [reference.get("url") for reference in (vuln.get("references") or [])[:6]],
    }


def osv_batch(queries: list[dict]) -> list[list[str]]:
    """OSV ids per query, in query order."""
    ids_per_query: list[list[str]] = []
    for start in range(0, len(queries), OSV_BATCH):
        batch = queries[start : start + OSV_BATCH]
        response = http_request(f"{OSV}/querybatch", method="POST", json_body={"queries": batch}, timeout=120)
        ids_per_query += [
            [vuln["id"] for vuln in result.get("vulns") or []] for result in (response or {}).get("results", [])
        ]
    return ids_per_query


def _osv_ids(query: dict, errors: list, label: str) -> list[str]:
    response = safe_call(http_request, f"{OSV}/query", method="POST", json_body=query, errors=errors, label=label)
    return [vuln["id"] for vuln in (response or {}).get("vulns") or []]


# ---------------------------------------------------------------- OSV


def _dependency_hits(deps: list, errors: list, all_ids: dict) -> list:
    queries = [
        {"package": {"name": dep["name"], "ecosystem": dep["ecosystem"]}, "version": dep["version"]} for dep in deps
    ]
    ids_per_dep = safe_call(osv_batch, queries, default=[], errors=errors, label="OSV querybatch")
    hits = []
    for dep, ids in zip(deps, ids_per_dep or [], strict=False):
        if not ids:
            continue
        hits.append(
            {
                "ecosystem": dep["ecosystem"],
                "name": dep["name"],
                "version": dep["version"],
                "direct": dep.get("direct"),
                "dev_only": dep.get("dev_only"),
                "origin": dep.get("origin"),
                "vuln_ids": ids,
            }
        )
        for vuln_id in ids:
            all_ids.setdefault(vuln_id, (dep["ecosystem"], dep["name"]))
    return hits


def _own_hits(own: list, errors: list, all_ids: dict) -> list:
    hits = []
    for package in own:
        query = {"package": {"name": package["name"], "ecosystem": package["ecosystem"]}}
        ids = _osv_ids(query, errors, "OSV own package")
        latest_ids = []
        if package.get("latest_version"):
            latest_ids = _osv_ids({**query, "version": package["latest_version"]}, errors, "OSV own latest")
        hits.append(
            {
                "ecosystem": package["ecosystem"],
                "name": package["name"],
                "latest_version": package.get("latest_version"),
                "all_version_vuln_ids": ids,
                "latest_version_vuln_ids": latest_ids,
            }
        )
        for vuln_id in ids:
            all_ids.setdefault(vuln_id, (package["ecosystem"], package["name"]))
    return hits


def _osv_details(all_ids: dict, cap: int, errors: list) -> dict:
    details = {}
    malware_first = sorted(all_ids, key=lambda vuln_id: (not vuln_id.startswith("MAL-"), vuln_id))
    for vuln_id in malware_first[:cap]:
        vuln = safe_call(
            http_request, f"{OSV}/vulns/{urllib.parse.quote(vuln_id)}", errors=errors, label=f"OSV {vuln_id}"
        )
        if vuln:
            details[vuln_id] = summarize_vuln(vuln, all_ids[vuln_id])
    if len(all_ids) > cap:
        errors.append(f"OSV details capped at {cap} of {len(all_ids)} ids")
    return details


# ---------------------------------------------------------------- GitHub advisories


def _ghsa_own(own: list, errors: list) -> list:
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


def _ghsa_malware(deps: list, own: list, errors: list) -> list:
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


def _repo_advisories(full_name: str, errors: list) -> list:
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


# ---------------------------------------------------------------- KEV, EPSS, Socket.dev


def _exploitation(config: dict, details: dict, cves: list, errors: list) -> set:
    """Mark each detail with CISA KEV membership and EPSS; return the KEV CVEs."""
    kev = set()
    if config["intel"].get("kev", True) and cves:
        feed = safe_call(http_request, KEV_FEED, timeout=120, errors=errors, label="CISA KEV")
        kev = {vuln["cveID"] for vuln in (feed or {}).get("vulnerabilities", [])} & set(cves)
    epss = {}
    if config["intel"].get("epss", True) and cves:
        for start in range(0, len(cves), EPSS_BATCH):
            response = safe_call(
                http_request,
                "https://api.first.org/data/v1/epss?cve=" + ",".join(cves[start : start + EPSS_BATCH]),
                errors=errors,
                label="EPSS",
            )
            for row in (response or {}).get("data", []):
                epss[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
    for detail in details.values():
        aliases = [alias for alias in [*detail["aliases"], detail["id"]] if alias.startswith("CVE-")]
        detail["in_cisa_kev"] = any(alias in kev for alias in aliases)
        detail["epss"] = max((epss[alias]["epss"] for alias in aliases if alias in epss), default=None)
    return kev


def _socket(config: dict, deps: list, errors: list) -> Any:
    key = os.environ.get(config["keys_env"].get("socket", "SOCKET_API_KEY"))
    if not key or not deps:
        return None
    components = [
        {"purl": f"pkg:{PURL_TYPE[dep['ecosystem']]}/{urllib.parse.quote(dep['name'], safe='/@')}@{dep['version']}"}
        for dep in deps
        if dep["ecosystem"] in PURL_TYPE
    ][:1000]
    auth = base64.b64encode(f"{key}:".encode()).decode()
    return safe_call(
        http_request,
        "https://api.socket.dev/v0/purl?alerts=true",
        method="POST",
        json_body={"components": components},
        headers={"Authorization": f"Basic {auth}"},
        timeout=180,
        errors=errors,
        label="Socket.dev",
    )


# ---------------------------------------------------------------- malware


def _is_malware(details: dict, vuln_id: str) -> bool:
    return vuln_id.startswith("MAL-") or bool(details.get(vuln_id, {}).get("is_malware"))


def _malware(details: dict, dep_hits: list, own_hits: list, ghsa_own: list, ghsa_malware: list) -> tuple[list, list]:
    """Malware that affects what a user installs today, and malware in this project's past releases."""
    current, historical = [], []
    for hit in dep_hits:
        current += [
            {
                "source": "OSV",
                "id": vuln_id,
                "package": f"{hit['ecosystem']}:{hit['name']}@{hit['version']}",
                "direct": hit.get("direct"),
                "summary": details.get(vuln_id, {}).get("summary"),
            }
            for vuln_id in hit["vuln_ids"]
            if _is_malware(details, vuln_id)
        ]
    for hit in own_hits:
        for vuln_id in hit["all_version_vuln_ids"]:
            if not _is_malware(details, vuln_id):
                continue
            record = {
                "source": "OSV",
                "id": vuln_id,
                "summary": details.get(vuln_id, {}).get("summary"),
                "published": details.get(vuln_id, {}).get("published"),
            }
            if vuln_id in hit["latest_version_vuln_ids"]:
                package = f"{hit['ecosystem']}:{hit['name']}@{hit['latest_version']} (this project, latest)"
                current.append(dict(record, package=package))
            else:
                historical.append(
                    dict(record, package=f"{hit['ecosystem']}:{hit['name']} (this project, earlier version)")
                )
    historical += [
        {
            "source": "GitHub Advisory (malware)",
            "id": advisory["ghsa_id"],
            "summary": advisory.get("summary"),
            "published": advisory.get("published_at"),
            "package": f"{advisory['package']} (this project)",
        }
        for advisory in ghsa_own
        if advisory.get("type") == "malware"
    ]
    for advisory in ghsa_malware:
        packages = ", ".join(f"{vuln['package']} {vuln['range']}" for vuln in advisory["vulnerabilities"])
        current.append(
            {
                "source": "GitHub Advisory (malware)",
                "id": advisory["ghsa_id"],
                "package": packages,
                "summary": advisory["summary"],
            }
        )
    unique = {}
    for record in historical:
        unique.setdefault(record["id"], record)
    return current, list(unique.values())


@main_guard
def main() -> None:
    """Collect vulnerability and malware intelligence and write data/intel.json."""
    run = run_from_argv(__doc__)
    config = load_config()
    target = run.target
    errors: list = []
    deps = all_dependencies(run)
    own = own_packages(run)
    all_ids: dict = {}
    dep_hits = _dependency_hits(deps, errors, all_ids)
    own_hits = _own_hits(own, errors, all_ids)
    commit_ids = _osv_ids({"commit": target["sha"]}, errors, "OSV commit")
    for vuln_id in commit_ids:
        all_ids.setdefault(vuln_id, None)
    details = _osv_details(all_ids, int(config["intel"]["max_vuln_details"]), errors)
    ghsa_own = _ghsa_own(own, errors)
    ghsa_malware = _ghsa_malware(deps, own, errors)
    repo_advisories = _repo_advisories(target["full_name"], errors)
    cves = sorted(
        {
            alias
            for detail in details.values()
            for alias in [*detail["aliases"], detail["id"]]
            if str(alias).startswith("CVE-")
        }
        | {advisory["cve_id"] for advisory in ghsa_own + repo_advisories if advisory.get("cve_id")}
    )
    kev = _exploitation(config, details, cves, errors)
    socket = _socket(config, deps, errors)
    malware_hits, historical_malware = _malware(details, dep_hits, own_hits, ghsa_own, ghsa_malware)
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
        "errors": errors,
        "notes": "Severity from CVSS v3 vector when present, else the source database label. NVD enrichment is "
        "partial since Apr 2026.",
    }
    run.write("intel.json", intel)
    log(
        f"intel: {len(dep_hits)} vulnerable deps, {len(details)} vuln records, {len(malware_hits)} malware hits, "
        f"{len(kev)} KEV"
    )


if __name__ == "__main__":
    main()
