"""Wire the inventory source and the project-file readers into the dependencies.json document."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from repo_risk.core import Run, Status
from repo_risk.supply_chain.dependencies.constants import (
    DEPSDEV_SYSTEM,
    MAX_HOOKS,
    MAX_NON_REGISTRY,
    NOTES,
    OSV_SCANNER,
)
from repo_risk.supply_chain.dependencies.model import Inventory
from repo_risk.supply_chain.dependencies.osv_report import add_report
from repo_risk.supply_chain.dependencies.project_files import read_project_files
from repo_risk.supply_chain.dependencies.readers import READERS, ProjectFileReader
from repo_risk.supply_chain.dependencies.sources import InventorySource


@dataclass(frozen=True)
class TreeScan:
    """What scanning the source tree reported: the engine, its run record and the lockfiles read."""

    engine: str
    record: dict[str, Any]
    lockfiles: list[str]


def build_document(
    run: Run, inventory: Inventory, scan: TreeScan, readers: Mapping[str, ProjectFileReader]
) -> dict[str, Any]:
    """The dependencies.json document from a filled inventory and the project's own files."""
    facts = read_project_files(run.src, readers)
    deps = inventory.sorted_deps()
    return {
        "engine": scan.engine,
        "osv_scanner": scan.record,
        "lockfiles": scan.lockfiles,
        "dependency_count": len(deps),
        "ecosystems": sorted({dep["ecosystem"] for dep in deps}),
        "dependencies": deps,
        "non_registry_sources": inventory.non_registry_sources[:MAX_NON_REGISTRY],
        "own_package_candidates": facts.own_packages(),
        "build_and_install_hooks": facts.hook_records()[:MAX_HOOKS],
        "parse_errors": scan.record.get("extraction_errors", []) + facts.errors,
        "depsdev_systems": DEPSDEV_SYSTEM,
        "notes": NOTES,
    }


def collect(run: Run, source: InventorySource, readers: Mapping[str, ProjectFileReader]) -> dict[str, Any]:
    """The dependencies.json document for a run."""
    inventory = Inventory()
    if run.src.is_dir():
        record, lockfiles = source.scan_tree(inventory)
    else:
        record, lockfiles = {"status": Status.SKIPPED, "reason": "no source tree"}, []
    return build_document(run, inventory, TreeScan(source.name, record, lockfiles), readers)


def document_from_report(run: Run, record: dict[str, Any], report: dict[str, Any] | None) -> dict[str, Any]:
    """The document for an osv-scanner run record and its parsed report (None when the run gave none)."""
    inventory = Inventory()
    lockfiles = add_report(inventory, report, run.src) if report else []
    return build_document(run, inventory, TreeScan(OSV_SCANNER, record, lockfiles), READERS)
