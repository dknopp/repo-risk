"""Compatibility shim: the code lives in src/repo_risk/supply_chain/dependencies."""

from __future__ import annotations

from repo_risk.supply_chain.dependencies.constants import (
    SKIP_DIRS,
    TEST_DIR,
)
from repo_risk.supply_chain.dependencies.model import (
    BuildHook,
    Dependency,
    Inventory,
    NonRegistrySource,
    OwnPackage,
    PackageId,
    ProjectFacts,
    Sighting,
    in_test_dir,
)

__all__ = [
    "SKIP_DIRS",
    "TEST_DIR",
    "BuildHook",
    "Dependency",
    "Inventory",
    "NonRegistrySource",
    "OwnPackage",
    "PackageId",
    "ProjectFacts",
    "Sighting",
    "in_test_dir",
]
