"""Checkpoint B data: license of the project and of every dependency, classified for commercial use.

Dependency licenses come from deps.dev (SPDX expressions). The project license comes
from GitHub's detection, the license files in the tree, and the package manifests.
Classification is a deterministic table; the dependencies subagent interprets it.
This is not legal advice and the report says so.

Usage: python -I licenses.py <run_dir>
"""

from __future__ import annotations

import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    all_dependencies,
    http_request,
    load_config,
    log,
    main_guard,
    read_text,
    run_from_argv,
    safe_call,
    walk_files,
)

OSV_TO_SYS = {
    "npm": "NPM",
    "PyPI": "PYPI",
    "crates.io": "CARGO",
    "Go": "GO",
    "Maven": "MAVEN",
    "NuGet": "NUGET",
    "RubyGems": "RUBYGEMS",
}

RANK = {
    "permissive": 0,
    "weak_copyleft": 1,
    "strong_copyleft": 2,
    "network_copyleft": 3,
    "source_available": 4,
    "non_commercial": 5,
    "unknown": 6,
}

COMMERCIAL = {
    "permissive": "Commercial-friendly: keep notices/attribution.",
    "weak_copyleft": (
        "Generally commercial-friendly: modifications to the licensed files/library must be shared; "
        "linking is usually fine."
    ),
    "strong_copyleft": (
        "Restrictive if you distribute: combined works must be released under the same license. "
        "Internal/SaaS use is usually fine."
    ),
    "network_copyleft": (
        "Restrictive including SaaS: offering modified versions over a network requires releasing source."
    ),
    "source_available": (
        "Not open source: production or competing commercial use is restricted; read the terms or buy a license."
    ),
    "non_commercial": "Commercial use is not permitted without a separate license.",
    "unknown": "License unknown or non-standard: needs human/legal review before commercial use.",
}

TABLE = [
    (r"^(AGPL|AGPL-\d)", "network_copyleft"),
    (
        (
            r"^(SSPL|BUSL|BSL-1\.1$|Elastic|ELv2|Confluent|RSAL|FSL|Fair|Commons-Clause"
            r"|LicenseRef-.*(BUSL|Elastic|SSPL|Commons))"
        ),
        "source_available",
    ),
    (
        r"(PolyForm-Noncommercial|PolyForm-Small-Business|PolyForm-Strict|CC-BY-NC|NonCommercial|Prosperity|JSON$)",
        "non_commercial",
    ),
    (r"^(GPL|EUPL|OSL|CC-BY-SA|Sleepycat|QPL|RPL|CECILL-2|CECILL$|SimPL|ODbL|CPAL|Watcom|Ms-RL$)", "strong_copyleft"),
    (
        r"^(LGPL|MPL|EPL|CDDL|CPL|Ms-RL|LPL|SPL|APSL|IPL|CECILL-C|ErlPL|NPL|Motosoto|Nokia|MS-RL|OCLC|CC-BY-SA-\d.*WITH)",
        "weak_copyleft",
    ),
    (
        (
            r"^(MIT|MIT-0|X11|BSD|0BSD|Apache|ISC|Zlib|zlib|BSL-1\.0|Unlicense|CC0|PSF|Python|BlueOak|UPL|Artistic-2"
            r"|WTFPL|PostgreSQL|NCSA|OpenSSL|"
            r"Unicode|CC-BY-\d|CC-BY-4|AFL|Ruby|PHP|Zope|W3C|HPND|ICU|bzip2|curl|Beerware|MulanPSL|ECL|EFL|Fair$"
            r"|Libpng|libtiff|BSD-Source|OFL|Vim|ImageMagick)"
        ),
        "permissive",
    ),
]
COMPILED = [(re.compile(pattern, re.I), category) for pattern, category in TABLE]
DEPSDEV_BATCH = 1000
# license files this many directories deep or less count as the project's
LICENSE_FILE_DEPTH = 2

FILE_SIGNS = [
    (r"GNU AFFERO GENERAL PUBLIC LICENSE", "AGPL-3.0"),
    (r"GNU LESSER GENERAL PUBLIC LICENSE", "LGPL"),
    (r"GNU GENERAL PUBLIC LICENSE\s+Version 3", "GPL-3.0"),
    (r"GNU GENERAL PUBLIC LICENSE\s+Version 2", "GPL-2.0"),
    (r"Server Side Public License", "SSPL-1.0"),
    (r"Business Source License", "BUSL-1.1"),
    (r"Elastic License", "Elastic-2.0"),
    (r"PolyForm Noncommercial", "PolyForm-Noncommercial-1.0.0"),
    (r"PolyForm", "PolyForm"),
    (r"Commons Clause", "Commons-Clause"),
    (r"Functional Source License", "FSL-1.1"),
    (r"Mozilla Public License,?\s+(v\.|Version)\s*2\.0", "MPL-2.0"),
    (r"Eclipse Public License", "EPL"),
    (r"Apache License\s+Version 2\.0", "Apache-2.0"),
    (r"Permission is hereby granted, free of charge", "MIT"),
    (r"Redistribution and use in source and binary forms", "BSD"),
    (r"Permission to use, copy, modify, and(/or)? distribute this software for any purpose", "ISC"),
    (r"This is free and unencumbered software released into the public domain", "Unlicense"),
    (r"CC0 1\.0 Universal", "CC0-1.0"),
    (r"The Software shall be used for Good, not Evil", "JSON"),
]
LICENSE_FILE = re.compile(
    r"(^|/)(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)([.\-_][A-Za-z0-9.\-]+)?$", re.I
)


def classify_id(license_id: str) -> str:
    """The commercial-use category of a single SPDX id."""
    license_id = license_id.strip().strip("()")
    if not license_id or license_id.upper() in (
        "NOASSERTION",
        "NONE",
        "UNKNOWN",
        "NON-STANDARD",
        "SEE LICENSE IN LICENSE",
    ):
        return "unknown"
    if re.search(r"WITH\s+(Classpath|GCC|LLVM|Autoconf|Bison|Font|Libtool|Universal-FOSS|OpenJDK)", license_id, re.I):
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


def _version_key(dep: dict) -> dict:
    return {"system": OSV_TO_SYS[dep["ecosystem"]], "name": dep["name"], "version": dep["version"]}


def depsdev_licenses(deps: list[dict], cap: int, errors: list) -> dict:
    """SPDX licenses per (system, name, version), from deps.dev's batch API or one lookup each."""
    licenses_by_version: dict = {}
    todo = [dep for dep in deps if dep["ecosystem"] in OSV_TO_SYS][:cap]
    requests = [{"versionKey": _version_key(dep)} for dep in todo]
    batch_ok = False
    for start in range(0, len(requests), DEPSDEV_BATCH):
        response = safe_call(
            http_request,
            "https://api.deps.dev/v3alpha/versionbatch",
            method="POST",
            json_body={"requests": requests[start : start + DEPSDEV_BATCH]},
            timeout=180,
            errors=errors,
            label="deps.dev versionbatch",
        )
        if not response:
            break
        batch_ok = True
        for entry in response.get("responses") or []:
            key = (entry.get("request") or {}).get("versionKey") or {}
            licenses = (entry.get("version") or {}).get("licenses") or []
            licenses_by_version[(key.get("system"), key.get("name"), key.get("version"))] = licenses
    if not batch_ok:
        for dep in todo:
            system = OSV_TO_SYS[dep["ecosystem"]]
            version = safe_call(
                http_request,
                f"https://api.deps.dev/v3/systems/{system}/packages/{urllib.parse.quote(dep['name'], safe='')}"
                f"/versions/{urllib.parse.quote(dep['version'], safe='')}",
                errors=None,
                label="deps.dev version",
            )
            licenses_by_version[(system, dep["name"], dep["version"])] = (version or {}).get("licenses") or []
    return licenses_by_version


def _dependency_rows(deps: list, license_map: dict) -> tuple[list, dict]:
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


def _license_files(src: Path) -> list:
    files = []
    if src.is_dir():
        for rel in walk_files(src):
            if LICENSE_FILE.search(rel) and rel.count("/") <= LICENSE_FILE_DEPTH:
                text = read_text(src / rel, 200_000)
                detected = [license_id for pattern, license_id in FILE_SIGNS if re.search(pattern, text, re.I)]
                files.append({"path": rel, "detected": detected[:4], "top_level": "/" not in rel})
    return files


def _project_signals(top: list, manifest_licenses: list, primary: str | None, project_category: str) -> list:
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


@main_guard
def main() -> None:
    """Classify the project's and dependencies' licenses and write data/licenses.json."""
    run = run_from_argv(__doc__)
    config = load_config()
    errors: list = []
    deps = all_dependencies(run)
    license_map = depsdev_licenses(deps, int(config["licenses"]["max_dependency_lookups"]), errors)
    rows, by_category = _dependency_rows(deps, license_map)
    repo = run.read("repo.json", {}) or {}
    files = _license_files(run.src)
    manifest_licenses = []
    for package in (run.read("packages.json", {}) or {}).get("own_packages", []):
        licenses = (package.get("latest") or {}).get("licenses")
        if licenses:
            manifest_licenses.append(
                {"package": package["name"], "ecosystem": package["ecosystem"], "licenses": licenses}
            )
    top = [file for file in files if file["top_level"]]
    primary = repo.get("license")
    if (not primary or primary == "NOASSERTION") and top and top[0]["detected"]:
        primary = top[0]["detected"][0]
    project_category = classify_expr(primary)
    runtime_counts: dict = {}
    for row in rows:
        if not row.get("dev_only"):
            runtime_counts[row["category"]] = runtime_counts.get(row["category"], 0) + 1
    licenses_report = {
        "project": {
            "spdx": primary,
            "category": project_category,
            "commercial_note": COMMERCIAL[project_category],
            "github_detected": repo.get("license"),
            "license_files": files[:40],
            "published_package_licenses": manifest_licenses,
            "signals": _project_signals(top, manifest_licenses, primary, project_category),
        },
        "dependency_category_counts": by_category,
        "runtime_dependency_category_counts": runtime_counts,
        "attention": [
            row
            for row in rows
            if RANK[row["category"]] >= RANK["strong_copyleft"] or (row["category"] == "unknown" and row["looked_up"])
        ][:400],
        "not_looked_up": sum(1 for row in rows if not row["looked_up"]),
        "dependencies": rows[:3000],
        "category_meaning": COMMERCIAL,
        "errors": errors,
        "notes": "Classification is a deterministic first pass over SPDX ids, not legal advice. OR picks the least "
        "restrictive option, AND the most.",
    }
    run.write("licenses.json", licenses_report)
    log(f"licenses: project {primary} ({project_category}); deps by category {by_category}")


if __name__ == "__main__":
    main()
