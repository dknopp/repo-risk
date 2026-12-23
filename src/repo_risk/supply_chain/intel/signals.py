"""Exploitation signals (CISA KEV, FIRST EPSS), Socket.dev alerts and the malware classification."""

from __future__ import annotations

import base64
import os
import urllib.parse
from collections.abc import Mapping
from typing import Any

from repo_risk.core import http_request, safe_call
from repo_risk.supply_chain.intel.constants import (
    EPSS_API,
    EPSS_BATCH,
    KEV_FEED,
    PURL_TYPE,
    SOCKET_API,
    SOCKET_MAX_COMPONENTS,
)


def mark_exploitation(config: Mapping[str, Any], details: dict, cves: list, errors: list) -> set:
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
                EPSS_API + ",".join(cves[start : start + EPSS_BATCH]),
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


def socket_alerts(config: Mapping[str, Any], deps: list, errors: list) -> Any:
    """Socket.dev alerts for the dependencies, or None without an API key."""
    key = os.environ.get(config["keys_env"].get("socket", "SOCKET_API_KEY"))
    if not key or not deps:
        return None
    components = [
        {"purl": f"pkg:{PURL_TYPE[dep['ecosystem']]}/{urllib.parse.quote(dep['name'], safe='/@')}@{dep['version']}"}
        for dep in deps
        if dep["ecosystem"] in PURL_TYPE
    ][:SOCKET_MAX_COMPONENTS]
    auth = base64.b64encode(f"{key}:".encode()).decode()
    return safe_call(
        http_request,
        SOCKET_API,
        method="POST",
        json_body={"components": components},
        headers={"Authorization": f"Basic {auth}"},
        timeout=180,
        errors=errors,
        label="Socket.dev",
    )


def is_malware(details: dict, vuln_id: str) -> bool:
    """Whether an OSV id is a malicious-package record."""
    return vuln_id.startswith("MAL-") or bool(details.get(vuln_id, {}).get("is_malware"))


def classify_malware(
    details: dict, dep_hits: list, own_hits: list, ghsa_own: list, ghsa_malware: list
) -> tuple[list, list]:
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
            if is_malware(details, vuln_id)
        ]
    for hit in own_hits:
        for vuln_id in hit["all_version_vuln_ids"]:
            if not is_malware(details, vuln_id):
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
