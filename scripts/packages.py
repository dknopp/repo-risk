"""Identify the packages this repository publishes and fetch deps.dev project data.

- deps.dev project record (Scorecard, license, OSS-Fuzz) for github.com/<owner>/<repo>
- packages deps.dev links to the repo, merged with manifest candidates; a candidate whose
  registry metadata points at a different repo is kept but marked unconfirmed
- for each own package's latest version, the resolved dependency graph from deps.dev
  (used when the repo has no lockfile; nothing is resolved locally)

Usage: python -I packages.py <run_dir>
"""

from __future__ import annotations

import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import http_request, log, main_guard, run_from_argv, safe_call  # noqa: E402

DEPSDEV = "https://api.deps.dev/v3"
SYS_TO_OSV = {
    "NPM": "npm",
    "PYPI": "PyPI",
    "CARGO": "crates.io",
    "GO": "Go",
    "MAVEN": "Maven",
    "NUGET": "NuGet",
    "RUBYGEMS": "RubyGems",
}
OSV_TO_SYS = {osv: system for system, osv in SYS_TO_OSV.items()}
MAX_OWN_PACKAGES = 15


def quote(text: str) -> str:
    """URL-quote a path segment (slashes included)."""
    return urllib.parse.quote(text, safe="")


def depsdev(path: str) -> Any:
    """GET a deps.dev v3 API path."""
    return http_request(DEPSDEV + path, timeout=60)


def registry_repo_url(ecosystem: str, name: str) -> str | None:
    """Repository URL the registry itself records for a package (for ownership confirmation)."""
    if ecosystem == "npm":
        meta = http_request(f"https://registry.npmjs.org/{quote(name).replace('%40', '@')}/latest")
        repository = meta.get("repository")
        return (repository.get("url") if isinstance(repository, dict) else repository) or None
    if ecosystem == "PyPI":
        meta = http_request(f"https://pypi.org/pypi/{quote(name)}/json")
        project = meta.get("info") or {}
        urls = [*(project.get("project_urls") or {}).values(), project.get("home_page") or ""]
        github_urls = [url for url in urls if url and "github.com" in url]
        # PyPI has no single repository field: return every GitHub URL (changelog links count),
        # newline-separated; the caller accepts a match on any of them.
        if github_urls:
            return "\n".join(dict.fromkeys(github_urls))
        return urls[0] if urls and urls[0] else None
    if ecosystem == "crates.io":
        meta = http_request(f"https://crates.io/api/v1/crates/{quote(name)}")
        return (meta.get("crate") or {}).get("repository")
    return None


def norm_repo(url: str | None) -> str:
    """owner/repo for a GitHub URL in any of its forms; other URLs normalised but kept whole."""
    if not url:
        return ""
    normalised = (
        url.lower()
        .replace("git+", "")
        .replace("git://", "https://")
        .replace("ssh://git@", "https://")
        .replace("git@github.com:", "https://github.com/")
    )
    normalised = normalised.split("#")[0].rstrip("/").removesuffix(".git")
    if "github.com/" not in normalised:
        return normalised
    return "/".join(normalised.split("github.com/")[-1].split("/")[:2])  # owner/repo, dropping /blob/main/...


def _linked_packages(key: str, errors: list) -> dict:
    versions = safe_call(depsdev, f"/projects/{key}:packageversions", errors=errors, label="deps.dev packageversions")
    linked: dict = {}
    for version in (versions or {}).get("versions") or []:
        version_key = version.get("versionKey") or {}
        package_key = (version_key.get("system"), version_key.get("name"))
        linked.setdefault(
            package_key,
            {
                "system": package_key[0],
                "name": package_key[1],
                "relation": version.get("relationType"),
                "provenance": version.get("relationProvenance"),
                "linked_versions": 0,
            },
        )
        linked[package_key]["linked_versions"] += 1
    return linked


def _manifest_packages(candidates: list, full_name: str, linked: dict) -> dict:
    """Packages whose manifest lives in this repo: the authoritative candidates."""
    own: dict = {}
    for candidate in candidates:
        system = OSV_TO_SYS.get(candidate["ecosystem"])
        if not system or (system, candidate["name"]) in own:
            continue
        registry_url = safe_call(
            registry_repo_url, candidate["ecosystem"], candidate["name"], errors=None, label="registry lookup"
        )
        if registry_url is None and candidate["ecosystem"] in ("npm", "PyPI", "crates.io"):
            # not published, or the registry has no repo field: keep as unconfirmed only if it exists
            path = f"/systems/{system}/packages/{quote(candidate['name'])}"
            if not safe_call(depsdev, path, errors=None, label="exists"):
                continue
        matching = [url for url in (registry_url or "").splitlines() if norm_repo(url) == full_name.lower()]
        if matching and registry_url and "\n" in registry_url:
            registry_url = matching[0]
        own[(system, candidate["name"])] = {
            "system": system,
            "ecosystem": candidate["ecosystem"],
            "name": candidate["name"],
            "manifest": candidate.get("manifest"),
            "registry_repository": registry_url,
            "confirmed_by": "registry repository field" if matching else "manifest name only",
            "confirmed": bool(matching),
            "name_collision_suspected": bool(registry_url) and not matching,
            "linked_by_depsdev": (system, candidate["name"]) in linked,
        }
    return own


def _linked_own_packages(linked: dict, full_name: str, repo_name: str) -> dict:
    """Without manifests (e.g. Go modules, monorepos built elsewhere), deps.dev links whose package
    name matches the repository name. Anything else that claims this repo is a third-party republish
    or bundled copy: recorded, not analysed as "own"."""
    own: dict = {}
    for (system, name), link in linked.items():
        if (
            system in SYS_TO_OSV
            and link.get("relation") == "SOURCE_REPO"
            and ">" not in (name or "")
            and (name.lower().split("/")[-1] == repo_name or name.lower().endswith("/" + full_name.lower()))
        ):
            own[(system, name)] = {
                "system": system,
                "ecosystem": SYS_TO_OSV[system],
                "name": name,
                "confirmed_by": f"deps.dev ({link.get('relation')}, {link.get('provenance')})",
                "confirmed": True,
            }
    return own


def _add_graph(graph_deps: dict, graph: dict, via: str) -> None:
    for node in graph.get("nodes") or []:
        if node.get("relation") == "SELF":
            continue
        version_key = node.get("versionKey") or {}
        system = version_key.get("system")
        key = (SYS_TO_OSV.get(system, system), version_key.get("name"), version_key.get("version"))
        graph_deps.setdefault(
            key,
            {
                "ecosystem": key[0],
                "name": key[1],
                "version": key[2],
                "relation": node.get("relation"),
                "via": via,
                "errors": node.get("errors") or None,
            },
        )


def _describe_package(system: str, name: str, package: dict, graph_deps: dict, errors: list) -> bool:
    """Add deps.dev version data and the latest version's dependency graph; False if deps.dev lacks it."""
    base = f"/systems/{system}/packages/{quote(name)}"
    record = safe_call(depsdev, base, errors=errors, label=f"deps.dev package {name}")
    if not record:
        return False
    versions = record.get("versions") or []
    default = next((version for version in versions if version.get("isDefault")), versions[-1] if versions else None)
    latest = (default or {}).get("versionKey", {}).get("version")
    package.update(
        {
            "version_count": len(versions),
            "latest_version": latest,
            "latest_published_at": (default or {}).get("publishedAt"),
            "recent_versions": [
                {
                    "version": version["versionKey"]["version"],
                    "published_at": version.get("publishedAt"),
                    "deprecated": version.get("isDeprecated"),
                }
                for version in versions[-15:]
            ],
        }
    )
    if not latest:
        return True
    version_path = f"{base}/versions/{quote(latest)}"
    detail = safe_call(depsdev, version_path, errors=errors, label="deps.dev version")
    if detail:
        package["latest"] = {
            "licenses": detail.get("licenses"),
            "advisory_keys": [advisory.get("id") for advisory in detail.get("advisoryKeys") or []],
            "slsa_provenances": detail.get("slsaProvenances"),
            "attestations": detail.get("attestations"),
            "registries": detail.get("registries"),
            "links": detail.get("links"),
        }
    graph = safe_call(depsdev, f"{version_path}:dependencies", errors=errors, label="deps.dev dependency graph")
    if graph:
        _add_graph(graph_deps, graph, f"{name}@{latest}")
        package["dependency_graph_size"] = len(graph.get("nodes") or []) - 1
    return True


@main_guard
def main() -> None:
    """Identify the project's own packages and write data/packages.json."""
    run = run_from_argv(__doc__)
    target = run.target
    errors: list = []
    full_name = target["full_name"]
    key = quote(f"github.com/{full_name}")
    project = safe_call(depsdev, f"/projects/{key}", errors=errors, label="deps.dev project")
    linked = _linked_packages(key, errors)
    candidates = (run.read("dependencies.json", {}) or {}).get("own_package_candidates") or []
    own = _manifest_packages(candidates, full_name, linked) or _linked_own_packages(
        linked, full_name, target["repo"].lower()
    )
    third_party = [
        f"{system}:{name}" for (system, name) in linked if (system, name) not in own and ">" not in (name or "")
    ]
    packages = []
    graph_deps: dict = {}
    ranked = sorted(own.items(), key=lambda item: (not item[1].get("confirmed"), item[0][1]))
    for (system, name), package in ranked[:MAX_OWN_PACKAGES]:
        if _describe_package(system, name, package, graph_deps, errors):
            packages.append(package)
    packages_report = {
        "depsdev_project": project,
        "scorecard_from_depsdev": (project or {}).get("scorecard"),
        "own_packages": packages,
        "other_packages_claiming_this_repo": {
            "count": len(third_party),
            "examples": sorted(third_party)[:25],
            "note": "Republished copies or forks whose metadata points at this repo. Not analysed; "
            "a large number of look-alikes can indicate typosquatting around a popular package.",
        },
        "resolved_graph_dependencies": sorted(
            graph_deps.values(), key=lambda dep: (dep["ecosystem"], dep["name"] or "")
        ),
        "errors": errors,
        "notes": "Dependency graph resolved by deps.dev for the latest published version of each own package.",
    }
    run.write("packages.json", packages_report)
    log(f"packages: {len(packages)} own packages; {len(graph_deps)} graph dependencies from deps.dev")


if __name__ == "__main__":
    main()
