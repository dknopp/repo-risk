"""crates.io: publisher changes across recent versions, and the latest .crate compared with the tree."""

from __future__ import annotations

import urllib.parse
from collections import Counter

from repo_risk.core import http_request, safe_call
from repo_risk.supply_chain.releases.artifacts import ReleaseContext, artifact_crate, find_tag
from repo_risk.supply_chain.releases.constants import CRATE_RECENT


def analyze_crate(context: ReleaseContext, package: dict) -> dict:
    """Publisher changes across a crate's recent versions, and its latest .crate compared with the tree."""
    name = package["name"]
    metadata = http_request(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}")
    owners = (
        safe_call(
            http_request,
            f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}/owners",
            errors=None,
            label="crate owners",
        )
        or {}
    )
    versions = sorted(metadata.get("versions") or [], key=lambda version: version.get("created_at") or "")
    rows, signals, seen = [], [], Counter()
    for version in versions[:-CRATE_RECENT]:
        seen[(version.get("published_by") or {}).get("login")] += 1
    for version in versions[-CRATE_RECENT:]:
        publisher = (version.get("published_by") or {}).get("login")
        if seen and publisher and publisher not in seen:
            signals.append(
                {
                    "type": "new_publisher",
                    "version": version["num"],
                    "detail": f"published by '{publisher}', who had not published earlier versions",
                }
            )
        seen[publisher] += 1
        rows.append(
            {
                "version": version["num"],
                "published": version.get("created_at"),
                "publisher": publisher,
                "yanked": version.get("yanked"),
                "tag": find_tag(context.tags, name, version["num"]),
            }
        )
    latest = (metadata.get("crate") or {}).get("max_stable_version") or (versions[-1]["num"] if versions else None)
    analysis = {
        "ecosystem": "crates.io",
        "name": name,
        "latest": latest,
        "version_count": len(versions),
        "owners": [owner.get("login") for owner in owners.get("users") or []],
        "versions": rows,
        "signals": signals,
    }
    if latest:
        comparison, artifact_signals = artifact_crate(context, name, latest)
        signals += artifact_signals
        if comparison:
            analysis["artifact"] = comparison
    return analysis
