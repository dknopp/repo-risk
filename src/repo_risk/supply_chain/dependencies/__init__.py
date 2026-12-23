"""Dependency inventory of a project: what it depends on, what it publishes, what runs at build time.

- sources.py:   open-source tools that list dependencies (osv-scanner today), behind InventorySource
- readers.py:   one function per project-file type, for what no tool reports (own packages, build
                hooks); register a new file type with @reads("<file name>")
- collector.py: wires them together into the dependencies.json document
- tool.py:      the check, as an ExternalTool; cli.py is its command-line entry point
"""

from __future__ import annotations

from repo_risk.supply_chain.dependencies.collector import build_document, collect
from repo_risk.supply_chain.dependencies.model import Inventory, PackageId, ProjectFacts, Sighting
from repo_risk.supply_chain.dependencies.project_files import read_project_files
from repo_risk.supply_chain.dependencies.readers import READERS, reads
from repo_risk.supply_chain.dependencies.sources import InventorySource, OsvScanner
from repo_risk.supply_chain.dependencies.tool import DependenciesTool

__all__ = [
    "READERS",
    "DependenciesTool",
    "Inventory",
    "InventorySource",
    "OsvScanner",
    "PackageId",
    "ProjectFacts",
    "Sighting",
    "build_document",
    "collect",
    "read_project_files",
    "reads",
]
