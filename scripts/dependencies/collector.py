"""Compatibility shim: the code lives in src/repo_risk/supply_chain/dependencies."""

from __future__ import annotations

from repo_risk.supply_chain.dependencies.collector import collect
from repo_risk.supply_chain.dependencies.constants import (
    DEPSDEV_SYSTEM,
    MAX_HOOKS,
    MAX_NON_REGISTRY,
    NOTES,
)

__all__ = [
    "DEPSDEV_SYSTEM",
    "MAX_HOOKS",
    "MAX_NON_REGISTRY",
    "NOTES",
    "collect",
]
