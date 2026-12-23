"""Compatibility shim: the code lives in src/repo_risk/supply_chain/dependencies."""

from __future__ import annotations

from repo_risk.supply_chain.dependencies.constants import (
    LIFECYCLE,
    SETUP_PY_NAME,
)
from repo_risk.supply_chain.dependencies.readers import (
    READERS,
    ProjectFileReader,
    read_build_script,
    read_cargo_toml,
    read_package_json,
    read_pyproject,
    read_setup_py,
    reads,
)

__all__ = [
    "LIFECYCLE",
    "READERS",
    "SETUP_PY_NAME",
    "ProjectFileReader",
    "read_build_script",
    "read_cargo_toml",
    "read_package_json",
    "read_pyproject",
    "read_setup_py",
    "reads",
]
