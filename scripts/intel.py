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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, all_dependencies, gh, gh_paged, http_request, load_config, log, main_guard,  # noqa: E402
                    own_packages, run_from_argv, safe_call)

OSV = "https://api.osv.dev/v1"
GHSA_ECO = {"npm": "npm", "PyPI": "pip", "crates.io": "rust", "Go": "go", "Maven": "maven", "NuGet": "nuget",
            "RubyGems": "rubygems", "Packagist": "composer", "Pub": "pub", "Hex": "erlang", "GitHub Actions": "actions"}
PURL_TYPE = {"npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "Go": "golang", "Maven": "maven", "NuGet": "nuget",
             "RubyGems": "gem", "Packagist": "composer"}

# ---------------------------------------------------------------- CVSS v3.x base score (FIRST spec)
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
      "A": {"H": 0.56, "L": 0.22, "N": 0}}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        s = m["S"]
        pr = {"N": 0.85, "L": 0.62 if s == "U" else 0.68, "H": 0.27 if s == "U" else 0.5}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(impact + expl, 10)) if s == "U" else _roundup(min(1.08 * (impact + expl), 10))
    except (KeyError, ValueError):
        return None


def severity_label(score: float | None) -> str:
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"


def summarize_vuln(v: dict, pkg: tuple | None = None) -> dict:
    sev_vec = next((s.get("score") for s in v.get("severity") or [] if s.get("type") == "CVSS_V3"), None)
    sev4 = next((s.get("score") for s in v.get("severity") or [] if s.get("type") == "CVSS_V4"), None)
    score = cvss3_score(sev_vec) if sev_vec else None
    db_sev = ((v.get("database_specific") or {}).get("severity") or "").lower() or None
    label = severity_label(score) if score is not None else ({"moderate": "medium"}.get(db_sev, db_sev) or "unknown")
    fixed = []
    for a in v.get("affected") or []:
        p = a.get("package") or {}
        if pkg and (p.get("ecosystem"), p.get("name")) != pkg:
            continue
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    fixed.append(e["fixed"])
    return {
        "id": v.get("id"), "summary": (v.get("summary") or (v.get("details") or "")[:240]).strip(),
        "aliases": v.get("aliases") or [], "published": v.get("published"), "modified": v.get("modified"),
        "withdrawn": v.get("withdrawn"), "cvss3_vector": sev_vec, "cvss4_vector": sev4, "cvss3_score": score,
        "severity": label, "fixed_versions": sorted(set(fixed))[:10],
        "is_malware": str(v.get("id", "")).startswith("MAL-") or "malicious" in (v.get("summary") or "").lower()[:80],
        "references": [r.get("url") for r in (v.get("references") or [])[:6]],
    }


def osv_batch(queries: list[dict]) -> list[list[str]]:
    out: list[list[str]] = []
    for i in range(0, len(queries), 900):
        res = http_request(f"{OSV}/querybatch", method="POST", data={"queries": queries[i:i + 900]}, timeout=120)
        for r in (res or {}).get("results", []):
            out.append([v["id"] for v in r.get("vulns") or []])
    return out


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    t = run.target
    errors: list = []
    deps = all_dependencies(run)
    own = own_packages(run)

    # ---- OSV: dependencies
    queries = [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]} for d in deps]
    ids_per_dep = safe_call(osv_batch, queries, default=[], errors=errors, label="OSV querybatch")
    dep_hits = []
    all_ids: dict = {}
    for d, ids in zip(deps, ids_per_dep or []):
        if ids:
            dep_hits.append({"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"],
                             "direct": d.get("direct"), "dev_only": d.get("dev_only"), "origin": d.get("origin"),
                             "vuln_ids": ids})
            for i in ids:
                all_ids.setdefault(i, (d["ecosystem"], d["name"]))

    # ---- OSV: the project's own packages (any version) and the scanned commit
    own_hits = []
    for p in own:
        res = safe_call(http_request, f"{OSV}/query", method="POST",
                        data={"package": {"name": p["name"], "ecosystem": p["ecosystem"]}}, errors=errors, label="OSV own package")
        ids = [v["id"] for v in (res or {}).get("vulns") or []]
        latest_ids = []
        if p.get("latest_version"):
            r2 = safe_call(http_request, f"{OSV}/query", method="POST",
                           data={"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["latest_version"]},
                           errors=errors, label="OSV own latest")
            latest_ids = [v["id"] for v in (r2 or {}).get("vulns") or []]
        own_hits.append({"ecosystem": p["ecosystem"], "name": p["name"], "latest_version": p.get("latest_version"),
                         "all_version_vuln_ids": ids, "latest_version_vuln_ids": latest_ids})
        for i in ids:
            all_ids.setdefault(i, (p["ecosystem"], p["name"]))
    commit_res = safe_call(http_request, f"{OSV}/query", method="POST", data={"commit": t["sha"]}, errors=errors, label="OSV commit")
    commit_ids = [v["id"] for v in (commit_res or {}).get("vulns") or []]
    for i in commit_ids:
        all_ids.setdefault(i, None)

    # ---- OSV details
    details = {}
    cap = int(cfg["intel"]["max_vuln_details"])
    mal_first = sorted(all_ids, key=lambda i: (not i.startswith("MAL-"), i))
    for vid in mal_first[:cap]:
        v = safe_call(http_request, f"{OSV}/vulns/{urllib.parse.quote(vid)}", errors=errors, label=f"OSV {vid}")
        if v:
            details[vid] = summarize_vuln(v, all_ids[vid])
    if len(all_ids) > cap:
        errors.append(f"OSV details capped at {cap} of {len(all_ids)} ids")

    # ---- GitHub advisories: own packages + malware for dependencies
    ghsa_own = []
    for p in own:
        eco = GHSA_ECO.get(p["ecosystem"])
        if not eco:
            continue
        adv = safe_call(gh_paged, "/advisories", {"ecosystem": eco, "affects": p["name"]}, max_items=200,
                        errors=errors, label="GHSA own")
        for a in adv or []:
            ghsa_own.append({"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "type": a.get("type"),
                             "severity": a.get("severity"), "summary": a.get("summary"), "published_at": a.get("published_at"),
                             "withdrawn_at": a.get("withdrawn_at"), "package": p["name"]})
    ghsa_malware = []
    by_eco: dict = {}
    for d in deps:
        if GHSA_ECO.get(d["ecosystem"]):
            by_eco.setdefault(GHSA_ECO[d["ecosystem"]], []).append(f"{d['name']}@{d['version']}")
    for p in own:  # only the version a user would install today; older malicious releases are history
        if GHSA_ECO.get(p["ecosystem"]) and p.get("latest_version"):
            by_eco.setdefault(GHSA_ECO[p["ecosystem"]], []).append(f"{p['name']}@{p['latest_version']}")
    for eco, items in by_eco.items():
        for i in range(0, len(items), 40):
            chunk = ",".join(items[i:i + 40])
            adv = safe_call(gh_paged, "/advisories", {"ecosystem": eco, "type": "malware", "affects": chunk},
                            max_items=300, errors=errors, label=f"GHSA malware {eco}")
            for a in adv or []:
                ghsa_malware.append({"ghsa_id": a.get("ghsa_id"), "summary": a.get("summary"), "published_at": a.get("published_at"),
                                     "vulnerabilities": [{"package": (x.get("package") or {}).get("name"),
                                                          "range": x.get("vulnerable_version_range")} for x in a.get("vulnerabilities") or []]})

    repo_adv = safe_call(gh_paged, f"/repos/{t['full_name']}/security-advisories", {"state": "published"}, max_items=200,
                         errors=errors, label="repo security advisories") or []
    repo_adv = [{"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "severity": a.get("severity"), "summary": a.get("summary"),
                 "published_at": a.get("published_at"), "state": a.get("state")} for a in repo_adv]

    # ---- KEV and EPSS on CVE aliases
    cves = sorted({a for d in details.values() for a in d["aliases"] + [d["id"]] if str(a).startswith("CVE-")}
                  | {a["cve_id"] for a in ghsa_own + repo_adv if a.get("cve_id")})
    kev = set()
    if cfg["intel"].get("kev", True) and cves:
        feed = safe_call(http_request, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                         timeout=120, errors=errors, label="CISA KEV")
        kev = {v["cveID"] for v in (feed or {}).get("vulnerabilities", [])} & set(cves)
    epss = {}
    if cfg["intel"].get("epss", True) and cves:
        for i in range(0, len(cves), 100):
            r = safe_call(http_request, "https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 100]),
                          errors=errors, label="EPSS")
            for row in (r or {}).get("data", []):
                epss[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
    for d in details.values():
        cv = [a for a in d["aliases"] + [d["id"]] if a.startswith("CVE-")]
        d["in_cisa_kev"] = any(c in kev for c in cv)
        d["epss"] = max((epss[c]["epss"] for c in cv if c in epss), default=None)

    # ---- optional Socket.dev
    socket = None
    key = os.environ.get(cfg["keys_env"].get("socket", "SOCKET_API_KEY"))
    if key and deps:
        comps = [{"purl": f"pkg:{PURL_TYPE[d['ecosystem']]}/{urllib.parse.quote(d['name'], safe='/@')}@{d['version']}"}
                 for d in deps if d["ecosystem"] in PURL_TYPE][:1000]
        auth = base64.b64encode(f"{key}:".encode()).decode()
        socket = safe_call(http_request, "https://api.socket.dev/v0/purl?alerts=true", method="POST",
                           data={"components": comps}, headers={"Authorization": f"Basic {auth}"}, timeout=180,
                           errors=errors, label="Socket.dev")

    malware_hits, historical_malware = [], []
    for h in dep_hits:
        for i in h["vuln_ids"]:
            if details.get(i, {}).get("is_malware") or i.startswith("MAL-"):
                malware_hits.append({"source": "OSV", "id": i, "package": f"{h['ecosystem']}:{h['name']}@{h['version']}",
                                     "direct": h.get("direct"), "summary": details.get(i, {}).get("summary")})
    for o in own_hits:
        for i in o["all_version_vuln_ids"]:
            if i.startswith("MAL-") or details.get(i, {}).get("is_malware"):
                rec = {"source": "OSV", "id": i, "summary": details.get(i, {}).get("summary"),
                       "published": details.get(i, {}).get("published")}
                if i in o["latest_version_vuln_ids"]:
                    malware_hits.append(dict(rec, package=f"{o['ecosystem']}:{o['name']}@{o['latest_version']} (this project, latest)"))
                else:
                    historical_malware.append(dict(rec, package=f"{o['ecosystem']}:{o['name']} (this project, earlier version)"))
    for a in ghsa_own:
        if a.get("type") == "malware":
            historical_malware.append({"source": "GitHub Advisory (malware)", "id": a["ghsa_id"], "summary": a.get("summary"),
                                       "published": a.get("published_at"), "package": f"{a['package']} (this project)"})
    for g in ghsa_malware:
        pk = ", ".join(f"{v['package']} {v['range']}" for v in g["vulnerabilities"])
        malware_hits.append({"source": "GitHub Advisory (malware)", "id": g["ghsa_id"], "package": pk, "summary": g["summary"]})
    seen_ids = set()
    historical_malware = [h for h in historical_malware if not (h["id"] in seen_ids or seen_ids.add(h["id"]))]

    sev_counts: dict = {}
    for h in dep_hits:
        for i in h["vuln_ids"]:
            s = details.get(i, {}).get("severity", "unknown")
            sev_counts[s] = sev_counts.get(s, 0) + 1
    out = {
        "dependencies_checked": len(deps),
        "vulnerable_dependencies": dep_hits,
        "own_package_vulnerabilities": own_hits,
        "commit_vulnerabilities": commit_ids,
        "vulnerability_details": details,
        "github_advisories_for_project": ghsa_own,
        "repo_security_advisories": repo_adv,
        "malware_hits": malware_hits,
        "historical_malware_in_project": historical_malware,
        "kev_cves": sorted(kev),
        "dependency_vuln_severity_counts": sev_counts,
        "socket": socket,
        "errors": errors,
        "notes": "Severity from CVSS v3 vector when present, else the source database label. NVD enrichment is partial since Apr 2026.",
    }
    run.write("intel.json", out)
    log(f"intel: {len(dep_hits)} vulnerable deps, {len(details)} vuln records, {len(malware_hits)} malware hits, {len(kev)} KEV")


if __name__ == "__main__":
    main()
