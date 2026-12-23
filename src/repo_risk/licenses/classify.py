"""Sorting SPDX ids and expressions into commercial-use categories, and the signals that follow."""

from __future__ import annotations

import re

from repo_risk.licenses.constants import COMPILED, LINKING_EXCEPTION, OSV_TO_SYS, RANK, UNKNOWN_IDS


def classify_id(license_id: str) -> str:
    """The commercial-use category of a single SPDX id."""
    license_id = license_id.strip().strip("()")
    if not license_id or license_id.upper() in UNKNOWN_IDS:
        return "unknown"
    if LINKING_EXCEPTION.search(license_id):
        return "weak_copyleft"
    base = license_id.split(" WITH ")[0].strip()
    for pattern, category in COMPILED:
        if pattern.search(base):
            return category
    return "unknown"


def classify_expr(expr: str | None) -> str:
    """OR -> least restrictive choice; AND -> most restrictive obligation."""
    if not expr:
        return "unknown"
    alternatives = re.split(r"\s+OR\s+|/", expr.replace("(", " ").replace(")", " "))
    best = None
    for alternative in alternatives:
        categories = [classify_id(part) for part in re.split(r"\s+AND\s+", alternative) if part.strip()]
        worst = max(categories, key=lambda category: RANK[category]) if categories else "unknown"
        if best is None or RANK[worst] < RANK[best]:
            best = worst
    return best or "unknown"


def dependency_rows(deps: list, license_map: dict) -> tuple[list, dict]:
    """One row per dependency with its license and category, and the count of each category."""
    rows, by_category = [], {}
    for dep in deps:
        licenses = license_map.get((OSV_TO_SYS.get(dep["ecosystem"]), dep["name"], dep["version"]))
        expr = " AND ".join(licenses) if licenses else None
        category = classify_expr(expr) if licenses is not None else "unknown"
        rows.append(
            {
                "ecosystem": dep["ecosystem"],
                "name": dep["name"],
                "version": dep["version"],
                "license": expr,
                "category": category,
                "direct": dep.get("direct"),
                "dev_only": dep.get("dev_only"),
                "origin": dep.get("origin"),
                "looked_up": licenses is not None,
            }
        )
        by_category[category] = by_category.get(category, 0) + 1
    return rows, by_category


def project_signals(top: list, manifest_licenses: list, primary: str | None, project_category: str) -> list:
    """Licensing oddities: mixed families in top-level files, or a published package that disagrees."""
    signals = []
    all_detected = {license_id for file in top for license_id in file["detected"]}
    if len({classify_id(license_id) for license_id in all_detected}) > 1:
        signals.append(
            "Top-level license files mention licenses of different families (dual-licensing or extra terms "
            "such as Commons Clause)."
        )
    for manifest in manifest_licenses:
        categories = {classify_expr(expr) for expr in manifest["licenses"]}
        if project_category not in categories and categories != {"unknown"}:
            signals.append(
                f"Published package {manifest['package']} declares {manifest['licenses']} which differs in family "
                f"from the repo license {primary}."
            )
    return signals
