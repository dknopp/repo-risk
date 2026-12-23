"""Compatibility shim: the code lives in src/repo_risk/supply_chain/dependencies."""

from __future__ import annotations

from repo_risk.supply_chain.dependencies.constants import (
    LOCKFILE_SOURCE,
    NON_REGISTRY_ECOSYSTEMS,
    PUBLIC_SOURCES,
)
from repo_risk.supply_chain.dependencies.osv_report import (
    add_report,
    registry_source,
    relative_path,
)

__all__ = [
    "LOCKFILE_SOURCE",
    "NON_REGISTRY_ECOSYSTEMS",
    "PUBLIC_SOURCES",
    "add_report",
    "registry_source",
    "relative_path",
]
