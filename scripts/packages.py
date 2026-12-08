"""Identify the packages this repository publishes and fetch deps.dev project data.

- deps.dev project record (Scorecard, license, OSS-Fuzz) for github.com/<owner>/<repo>
- packages deps.dev links to the repo, merged with manifest candidates; a candidate whose
  registry metadata points at a different repo is kept but marked unconfirmed
- for each own package's latest version, the resolved dependency graph from deps.dev
  (used when the repo has no lockfile; nothing is resolved locally)

Usage: python -I packages.py <run_dir>
"""
from __future__ import annotations

import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, http_request, log, main_guard, run_from_argv, safe_call  # noqa: E402

DD = "https://api.deps.dev/v3"
SYS_TO_OSV = {"NPM": "npm", "PYPI": "PyPI", "CARGO": "crates.io", "GO": "Go", "MAVEN": "Maven",
              "NUGET": "NuGet", "RUBYGEMS": "RubyGems"}
OSV_TO_SYS = {v: k for k, v in SYS_TO_OSV.items()}


def q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def dd(path: str):
    return http_request(DD + path, timeout=60)


def registry_repo_url(eco: str, name: str) -> str | None:
    """Repository URL the registry itself records for a package (for ownership confirmation)."""
    if eco == "npm":
        j = http_request(f"https://registry.npmjs.org/{q(name).replace('%40', '@')}/latest")
        r = j.get("repository")
        return (r.get("url") if isinstance(r, dict) else r) or None
    if eco == "PyPI":
        j = http_request(f"https://pypi.org/pypi/{q(name)}/json")
        info = j.get("info") or {}
        urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
        gh = [u for u in urls if u and "github.com" in u]
        # PyPI has no single repository field: return every GitHub URL (changelog links count),
        # newline-separated; the caller accepts a match on any of them.
        return "\n".join(dict.fromkeys(gh)) if gh else (urls[0] if urls and urls[0] else None)
    if eco == "crates.io":
        j = http_request(f"https://crates.io/api/v1/crates/{q(name)}")
        return (j.get("crate") or {}).get("repository")
    return None


def norm_repo(url: str | None) -> str:
    if not url:
        return ""
    u = url.lower().replace("git+", "").replace("git://", "https://").replace("ssh://git@", "https://").replace("git@github.com:", "https://github.com/")
    u = u.split("#")[0].rstrip("/")
    if u.endswith(".git"):
        u = u[:-4]
    if "github.com/" not in u:
        return u
    return "/".join(u.split("github.com/")[-1].split("/")[:2])  # owner/repo, dropping /blob/main/... etc.


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    t = run.target
    errors: list = []
    full = t["full_name"]
    key = q(f"github.com/{full}")

    project = safe_call(dd, f"/projects/{key}", errors=errors, label="deps.dev project")
    pv = safe_call(dd, f"/projects/{key}:packageversions", errors=errors, label="deps.dev packageversions") or {}
    linked: dict = {}
    for v in pv.get("versions") or []:
        vk = v.get("versionKey") or {}
        k = (vk.get("system"), vk.get("name"))
        linked.setdefault(k, {"system": k[0], "name": k[1], "relation": v.get("relationType"),
                              "provenance": v.get("relationProvenance"), "linked_versions": 0})
        linked[k]["linked_versions"] += 1

    deps_info = run.read("dependencies.json", {}) or {}
    candidates = deps_info.get("own_package_candidates") or []
    own: dict = {}
    # 1. Packages whose manifest lives in this repo are the authoritative candidates.
    for c in candidates:
        system = OSV_TO_SYS.get(c["ecosystem"])
        if not system or (system, c["name"]) in own:
            continue
        reg = safe_call(registry_repo_url, c["ecosystem"], c["name"], errors=None, label="registry lookup")
        if reg is None and c["ecosystem"] in ("npm", "PyPI", "crates.io"):
            # not published, or the registry has no repo field: keep as unconfirmed only if it exists
            exists = safe_call(dd, f"/systems/{system}/packages/{q(c['name'])}", errors=None, label="exists")
            if not exists:
                continue
        match = any(norm_repo(r) == full.lower() for r in (reg or "").splitlines())
        if match and reg and "\n" in reg:
            reg = next(r for r in reg.splitlines() if norm_repo(r) == full.lower())
        own[(system, c["name"])] = {"system": system, "ecosystem": c["ecosystem"], "name": c["name"],
                                    "manifest": c.get("manifest"), "registry_repository": reg,
                                    "confirmed_by": "registry repository field" if match else "manifest name only",
                                    "confirmed": match,
                                    "name_collision_suspected": bool(reg) and not match,
                                    "linked_by_depsdev": (system, c["name"]) in linked}

    # 2. Without manifests (e.g. Go modules, monorepos built elsewhere), fall back to deps.dev
    #    links whose package name matches the repository name. Anything else that claims this
    #    repo is a third-party republish or bundled copy: recorded, not analysed as "own".
    repo_name = t["repo"].lower()
    if not own:
        for (system, name), info in linked.items():
            if system in SYS_TO_OSV and info.get("relation") == "SOURCE_REPO" and ">" not in (name or "") \
                    and (name.lower().split("/")[-1] == repo_name or name.lower().endswith("/" + full.lower())):
                own[(system, name)] = {"system": system, "ecosystem": SYS_TO_OSV[system], "name": name,
                                       "confirmed_by": f"deps.dev ({info.get('relation')}, {info.get('provenance')})", "confirmed": True}
    third_party = [f"{s}:{n}" for (s, n) in linked if (s, n) not in own and ">" not in (n or "")]

    packages = []
    graph_deps: dict = {}
    ranked = sorted(own.items(), key=lambda kv: (not kv[1].get("confirmed"), kv[0][1]))
    for (system, name), o in ranked[:15]:
        pk = safe_call(dd, f"/systems/{system}/packages/{q(name)}", errors=errors, label=f"deps.dev package {name}")
        if not pk:
            continue
        versions = pk.get("versions") or []
        default = next((v for v in versions if v.get("isDefault")), versions[-1] if versions else None)
        latest = (default or {}).get("versionKey", {}).get("version")
        o.update({"version_count": len(versions), "latest_version": latest,
                  "latest_published_at": (default or {}).get("publishedAt"),
                  "recent_versions": [{"version": v["versionKey"]["version"], "published_at": v.get("publishedAt"),
                                       "deprecated": v.get("isDeprecated")} for v in versions[-15:]]})
        if latest:
            ver = safe_call(dd, f"/systems/{system}/packages/{q(name)}/versions/{q(latest)}", errors=errors, label="deps.dev version")
            if ver:
                o["latest"] = {"licenses": ver.get("licenses"), "advisory_keys": [a.get("id") for a in ver.get("advisoryKeys") or []],
                               "slsa_provenances": ver.get("slsaProvenances"), "attestations": ver.get("attestations"),
                               "registries": ver.get("registries"), "links": ver.get("links")}
            g = safe_call(dd, f"/systems/{system}/packages/{q(name)}/versions/{q(latest)}:dependencies", errors=errors,
                          label="deps.dev dependency graph")
            if g:
                for n in g.get("nodes") or []:
                    vk = n.get("versionKey") or {}
                    if n.get("relation") == "SELF":
                        continue
                    k = (SYS_TO_OSV.get(vk.get("system"), vk.get("system")), vk.get("name"), vk.get("version"))
                    graph_deps.setdefault(k, {"ecosystem": k[0], "name": k[1], "version": k[2],
                                              "relation": n.get("relation"), "via": f"{name}@{latest}",
                                              "errors": n.get("errors") or None})
                o["dependency_graph_size"] = len(g.get("nodes") or []) - 1
        packages.append(o)

    out = {
        "depsdev_project": project,
        "scorecard_from_depsdev": (project or {}).get("scorecard"),
        "own_packages": packages,
        "other_packages_claiming_this_repo": {"count": len(third_party), "examples": sorted(third_party)[:25],
                                              "note": "Republished copies or forks whose metadata points at this repo. Not analysed; "
                                                      "a large number of look-alikes can indicate typosquatting around a popular package."},
        "resolved_graph_dependencies": sorted(graph_deps.values(), key=lambda d: (d["ecosystem"], d["name"] or "")),
        "errors": errors,
        "notes": "Dependency graph resolved by deps.dev for the latest published version of each own package.",
    }
    run.write("packages.json", out)
    log(f"packages: {len(packages)} own packages; {len(graph_deps)} graph dependencies from deps.dev")


if __name__ == "__main__":
    main()
