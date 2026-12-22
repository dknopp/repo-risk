"""The union of the dependencies the collectors recorded."""

from __future__ import annotations

from repo_risk.core.run import Run


def all_dependencies(run: Run, include_test: bool = False) -> list[dict]:
    """Lockfile dependencies (excluding test/example lockfiles), sandbox-resolved trees (deep mode) and the
    deps.dev graph."""
    seen: dict = {}
    for dep in (run.read("dependencies.json", {}) or {}).get("dependencies", []):
        if dep.get("in_test_dir") and not include_test:
            continue
        seen[(dep["ecosystem"], dep["name"], dep["version"])] = {**dep, "origin": "lockfile"}
    for dep in (run.read("resolve.json", {}) or {}).get("dependencies", []):  # deep mode: sandbox-resolved trees
        key = (dep["ecosystem"], dep["name"], dep["version"])
        if key not in seen and not (dep.get("in_test_dir") and not include_test):
            seen[key] = {**dep, "origin": "sandbox-resolved"}
    for dep in (run.read("packages.json", {}) or {}).get("resolved_graph_dependencies", []):
        key = (dep["ecosystem"], dep["name"], dep["version"])
        if key not in seen and dep.get("name") and dep.get("version"):
            seen[key] = {**dep, "origin": "deps.dev graph", "direct": dep.get("relation") == "DIRECT"}
    return list(seen.values())


def own_packages(run: Run) -> list[dict]:
    """The packages the project itself publishes, as found by packages.py."""
    return (run.read("packages.json", {}) or {}).get("own_packages", [])
