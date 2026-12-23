"""Compatibility shim: the code lives in src/repo_risk/supply_chain/dependencies."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))
from repo_risk.supply_chain.dependencies import (  # noqa: E402
    READERS,
    Inventory,
    InventorySource,
    OsvScanner,
    PackageId,
    ProjectFacts,
    Sighting,
    read_project_files,
    reads,
)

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
