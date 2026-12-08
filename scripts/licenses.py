"""Checkpoint B data: license of the project and of every dependency, classified for commercial use.

Dependency licenses come from deps.dev (SPDX expressions). The project license comes
from GitHub's detection, the license files in the tree, and the package manifests.
Classification is a deterministic table; the dependencies subagent interprets it.
This is not legal advice and the report says so.

Usage: python -I licenses.py <run_dir>
"""
from __future__ import annotations

import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, all_dependencies, http_request, load_config, log, main_guard, read_text, run_from_argv, safe_call, walk_files  # noqa: E402

OSV_TO_SYS = {"npm": "NPM", "PyPI": "PYPI", "crates.io": "CARGO", "Go": "GO", "Maven": "MAVEN", "NuGet": "NUGET", "RubyGems": "RUBYGEMS"}

RANK = {"permissive": 0, "weak_copyleft": 1, "strong_copyleft": 2, "network_copyleft": 3,
        "source_available": 4, "non_commercial": 5, "unknown": 6}

COMMERCIAL = {
    "permissive": "Commercial-friendly: keep notices/attribution.",
    "weak_copyleft": "Generally commercial-friendly: modifications to the licensed files/library must be shared; linking is usually fine.",
    "strong_copyleft": "Restrictive if you distribute: combined works must be released under the same license. Internal/SaaS use is usually fine.",
    "network_copyleft": "Restrictive including SaaS: offering modified versions over a network requires releasing source.",
    "source_available": "Not open source: production or competing commercial use is restricted; read the terms or buy a license.",
    "non_commercial": "Commercial use is not permitted without a separate license.",
    "unknown": "License unknown or non-standard: needs human/legal review before commercial use.",
}

TABLE = [
    (r"^(AGPL|AGPL-\d)", "network_copyleft"),
    (r"^(SSPL|BUSL|BSL-1\.1$|Elastic|ELv2|Confluent|RSAL|FSL|Fair|Commons-Clause|LicenseRef-.*(BUSL|Elastic|SSPL|Commons))", "source_available"),
    (r"(PolyForm-Noncommercial|PolyForm-Small-Business|PolyForm-Strict|CC-BY-NC|NonCommercial|Prosperity|JSON$)", "non_commercial"),
    (r"^(GPL|EUPL|OSL|CC-BY-SA|Sleepycat|QPL|RPL|CECILL-2|CECILL$|SimPL|ODbL|CPAL|Watcom|Ms-RL$)", "strong_copyleft"),
    (r"^(LGPL|MPL|EPL|CDDL|CPL|Ms-RL|LPL|SPL|APSL|IPL|CECILL-C|ErlPL|NPL|Motosoto|Nokia|MS-RL|OCLC|CC-BY-SA-\d.*WITH)", "weak_copyleft"),
    (r"^(MIT|MIT-0|X11|BSD|0BSD|Apache|ISC|Zlib|zlib|BSL-1\.0|Unlicense|CC0|PSF|Python|BlueOak|UPL|Artistic-2|WTFPL|PostgreSQL|NCSA|OpenSSL|"
     r"Unicode|CC-BY-\d|CC-BY-4|AFL|Ruby|PHP|Zope|W3C|HPND|ICU|bzip2|curl|Beerware|MulanPSL|ECL|EFL|Fair$|Libpng|libtiff|BSD-Source|OFL|Vim|ImageMagick)", "permissive"),
]
COMPILED = [(re.compile(rx, re.I), cat) for rx, cat in TABLE]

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
LICENSE_FILE = re.compile(r"(^|/)(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)([.\-_][A-Za-z0-9.\-]+)?$", re.I)


def classify_id(lid: str) -> str:
    lid = lid.strip().strip("()")
    if not lid or lid.upper() in ("NOASSERTION", "NONE", "UNKNOWN", "NON-STANDARD", "SEE LICENSE IN LICENSE"):
        return "unknown"
    if re.search(r"WITH\s+(Classpath|GCC|LLVM|Autoconf|Bison|Font|Libtool|Universal-FOSS|OpenJDK)", lid, re.I):
        return "weak_copyleft"
    base = lid.split(" WITH ")[0].strip()
    for rx, cat in COMPILED:
        if rx.search(base):
            return cat
    return "unknown"


def classify_expr(expr: str | None) -> str:
    """OR -> least restrictive choice; AND -> most restrictive obligation."""
    if not expr:
        return "unknown"
    e = expr.replace("(", " ").replace(")", " ")
    ors = re.split(r"\s+OR\s+|/", e)
    best = None
    for alt in ors:
        cats = [classify_id(x) for x in re.split(r"\s+AND\s+", alt) if x.strip()]
        worst = max(cats, key=lambda c: RANK[c]) if cats else "unknown"
        if best is None or RANK[worst] < RANK[best]:
            best = worst
    return best or "unknown"


def depsdev_licenses(deps: list[dict], cap: int, errors: list) -> dict:
    out: dict = {}
    todo = [d for d in deps if d["ecosystem"] in OSV_TO_SYS][:cap]
    reqs = [{"versionKey": {"system": OSV_TO_SYS[d["ecosystem"]], "name": d["name"], "version": d["version"]}} for d in todo]
    batch_ok = False
    for i in range(0, len(reqs), 1000):
        res = safe_call(http_request, "https://api.deps.dev/v3alpha/versionbatch", method="POST",
                        data={"requests": reqs[i:i + 1000]}, timeout=180, errors=errors, label="deps.dev versionbatch")
        if not res:
            break
        batch_ok = True
        for r in res.get("responses") or []:
            vk = (r.get("request") or {}).get("versionKey") or {}
            v = r.get("version") or {}
            out[(vk.get("system"), vk.get("name"), vk.get("version"))] = v.get("licenses") or []
    if not batch_ok:
        for d in todo:
            sysn = OSV_TO_SYS[d["ecosystem"]]
            v = safe_call(http_request, f"https://api.deps.dev/v3/systems/{sysn}/packages/{urllib.parse.quote(d['name'], safe='')}"
                          f"/versions/{urllib.parse.quote(d['version'], safe='')}", errors=None, label="deps.dev version")
            out[(sysn, d["name"], d["version"])] = (v or {}).get("licenses") or []
    return out


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    errors: list = []
    deps = all_dependencies(run)
    lic_map = depsdev_licenses(deps, int(cfg["licenses"]["max_dependency_lookups"]), errors)

    rows, by_cat = [], {}
    for d in deps:
        sysn = OSV_TO_SYS.get(d["ecosystem"])
        lics = lic_map.get((sysn, d["name"], d["version"]))
        expr = " AND ".join(lics) if lics else None
        cat = classify_expr(expr) if lics is not None else "unknown"
        row = {"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"], "license": expr,
               "category": cat, "direct": d.get("direct"), "dev_only": d.get("dev_only"), "origin": d.get("origin"),
               "looked_up": lics is not None}
        rows.append(row)
        by_cat.setdefault(cat, 0)
        by_cat[cat] += 1

    # ---- project license
    repo = run.read("repo.json", {}) or {}
    files = []
    if os.path.isdir(run.src):
        for rel in walk_files(run.src):
            if LICENSE_FILE.search(rel) and rel.count("/") <= 2:
                txt = read_text(os.path.join(run.src, rel), 200_000)
                detected = [lid for rx, lid in FILE_SIGNS if re.search(rx, txt, re.I)]
                files.append({"path": rel, "detected": detected[:4], "top_level": "/" not in rel})
    manifest_licenses = []
    for o in (run.read("packages.json", {}) or {}).get("own_packages", []):
        lic = (o.get("latest") or {}).get("licenses")
        if lic:
            manifest_licenses.append({"package": o["name"], "ecosystem": o["ecosystem"], "licenses": lic})
    top = [f for f in files if f["top_level"]]
    primary = repo.get("license")
    if (not primary or primary == "NOASSERTION") and top and top[0]["detected"]:
        primary = top[0]["detected"][0]
    project_cat = classify_expr(primary)
    signals = []
    all_detected = {x for f in top for x in f["detected"]}
    if len({classify_id(x) for x in all_detected}) > 1:
        signals.append("Top-level license files mention licenses of different families (dual-licensing or extra terms such as Commons Clause).")
    for m in manifest_licenses:
        cats = {classify_expr(x) for x in m["licenses"]}
        if project_cat not in cats and cats != {"unknown"}:
            signals.append(f"Published package {m['package']} declares {m['licenses']} which differs in family from the repo license {primary}.")

    def summary_for(filter_fn):
        sel = [r for r in rows if filter_fn(r)]
        cats = {}
        for r in sel:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
        return cats

    out = {
        "project": {"spdx": primary, "category": project_cat, "commercial_note": COMMERCIAL[project_cat],
                    "github_detected": repo.get("license"), "license_files": files[:40],
                    "published_package_licenses": manifest_licenses, "signals": signals},
        "dependency_category_counts": by_cat,
        "runtime_dependency_category_counts": summary_for(lambda r: not r.get("dev_only")),
        "attention": [r for r in rows if RANK[r["category"]] >= RANK["strong_copyleft"]
                      or (r["category"] == "unknown" and r["looked_up"])][:400],
        "not_looked_up": sum(1 for r in rows if not r["looked_up"]),
        "dependencies": rows[:3000],
        "category_meaning": COMMERCIAL,
        "errors": errors,
        "notes": "Classification is a deterministic first pass over SPDX ids, not legal advice. OR picks the least restrictive option, AND the most.",
    }
    run.write("licenses.json", out)
    log(f"licenses: project {primary} ({project_cat}); deps by category {by_cat}")


if __name__ == "__main__":
    main()
