"""Dependency inventory of a project: what it depends on, what it publishes, what runs at build time.

- sources.py:  open-source tools that list dependencies (osv-scanner today), behind InventorySource
- readers.py:  one function per project-file type, for what no tool reports (own packages, build
               hooks); register a new file type with @reads("<file name>")
- collector.py: wires them together and writes data/dependencies.json
"""

from .model import Inventory, PackageId, ProjectFacts, Sighting
from .project_files import read_project_files
from .readers import READERS, reads
from .sources import InventorySource, OsvScanner

__all__ = [
    "READERS",
    "Inventory",
    "InventorySource",
    "OsvScanner",
    "PackageId",
    "ProjectFacts",
    "Sighting",
    "read_project_files",
    "reads",
]
