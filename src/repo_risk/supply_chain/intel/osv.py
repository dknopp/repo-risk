"""OSV.dev lookups, CVSS v3 scoring and the fields kept from an OSV record."""

from __future__ import annotations

import math
import urllib.parse

from repo_risk.core import http_request, safe_call
from repo_risk.supply_chain.intel.constants import (
    CRITICAL_FROM,
    CVSS_WEIGHTS,
    HIGH_FROM,
    MEDIUM_FROM,
    OSV,
    OSV_BATCH,
)


def _roundup(value: float) -> float:
    scaled = round(value * 100000)
    return scaled / 100000.0 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score of a vector string, or None when it does not parse."""
    weights = CVSS_WEIGHTS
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


def osv_ids(query: dict, errors: list, label: str) -> list[str]:
    """OSV ids matching one query; a failed lookup is recorded in errors."""
    response = safe_call(http_request, f"{OSV}/query", method="POST", json_body=query, errors=errors, label=label)
    return [vuln["id"] for vuln in (response or {}).get("vulns") or []]


def dependency_hits(deps: list, errors: list, all_ids: dict) -> list:
    """Dependencies with OSV records; their ids are added to all_ids."""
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


def own_package_hits(own: list, errors: list, all_ids: dict) -> list:
    """OSV ids of each own package, over all versions and the latest."""
    hits = []
    for package in own:
        query = {"package": {"name": package["name"], "ecosystem": package["ecosystem"]}}
        ids = osv_ids(query, errors, "OSV own package")
        latest_ids = []
        if package.get("latest_version"):
            latest_ids = osv_ids({**query, "version": package["latest_version"]}, errors, "OSV own latest")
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


def vulnerability_details(all_ids: dict, cap: int, errors: list) -> dict:
    """The summarised OSV record of each id, malware first, up to cap."""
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
