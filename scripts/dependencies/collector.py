"""The dependencies collector: inventory a source tree and write data/dependencies.json.

Usage: python -I scripts/dependencies <run_dir>
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from common import Run, Status, log, main_guard, run_from_argv

from .model import Inventory
from .project_files import read_project_files
from .readers import READERS, ProjectFileReader
from .sources import InventorySource, OsvScanner

DEPSDEV_SYSTEM = {
    "npm": "NPM",
    "PyPI": "PYPI",
    "crates.io": "CARGO",
    "Go": "GO",
    "Maven": "MAVEN",
    "NuGet": "NUGET",
    "RubyGems": "RUBYGEMS",
}
MAX_NON_REGISTRY = 500
MAX_HOOKS = 300
NOTES = (
    "Inventory by osv-scanner (lockfiles read as data; manifests without a lockfile resolved via deps.dev). "
    "direct is null: osv-scanner does not report direct vs transitive. Install-script flags of dependencies are "
    "not reported by osv-scanner. Entries with in_test_dir=true come only from test/example files. If "
    "osv_scanner.status is not ok, the inventory is unassessable."
)


def collect(run: Run, source: InventorySource, readers: Mapping[str, ProjectFileReader]) -> dict[str, Any]:
    """The dependencies.json document for a run."""
    inventory = Inventory()
    if run.src.is_dir():
        record, lockfiles = source.scan_tree(inventory)
    else:
        record, lockfiles = {"status": Status.SKIPPED, "reason": "no source tree"}, []
    facts = read_project_files(run.src, readers)
    deps = inventory.sorted_deps()
    return {
        "engine": source.name,
        "osv_scanner": record,
        "lockfiles": lockfiles,
        "dependency_count": len(deps),
        "ecosystems": sorted({dep["ecosystem"] for dep in deps}),
        "dependencies": deps,
        "non_registry_sources": inventory.non_registry_sources[:MAX_NON_REGISTRY],
        "own_package_candidates": facts.own_packages(),
        "build_and_install_hooks": facts.hook_records()[:MAX_HOOKS],
        "parse_errors": record.get("extraction_errors", []) + facts.errors,
        "depsdev_systems": DEPSDEV_SYSTEM,
        "notes": NOTES,
    }


@main_guard
def main() -> None:
    """Inventory the run's source tree with osv-scanner and the project-file readers."""
    run = run_from_argv(__doc__)
    document = collect(run, OsvScanner(run), READERS)
    run.write("dependencies.json", document)
    log(
        f"dependencies: osv-scanner {document['osv_scanner']['status']}, {document['dependency_count']} "
        f"dependencies from {len(document['lockfiles'])} lockfiles; "
        f"{len(document['own_package_candidates'])} own packages"
    )
