"""Translate an osv-scanner JSON report into Inventory entries."""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import Any

from .model import Inventory, NonRegistrySource, PackageId, Sighting

# osv-scanner reports git dependencies under this ecosystem
NON_REGISTRY_ECOSYSTEMS = frozenset({"GIT"})
# purl `source` qualifiers that mean the public registry
PUBLIC_SOURCES = (None, "PUBLIC_REGISTRY")
LOCKFILE_SOURCE = "lockfile"


def relative_path(path: str, root: Path) -> str:
    """osv-scanner's path for a file (absolute, sometimes without the drive) relative to root."""
    text = path.replace("\\", "/")
    root_text = root.as_posix().split(":", 1)[-1].lstrip("/")
    index = text.lower().find(root_text.lower())
    if index < 0:
        return text
    return text[index + len(root_text) :].lstrip("/")


def registry_source(purl: str) -> str | None:
    """The `source` qualifier osv-scanner puts on a purl (e.g. PUBLIC_REGISTRY), if any."""
    query = urllib.parse.urlsplit(purl).query
    return (urllib.parse.parse_qs(query).get("source") or [None])[0]


def _is_non_registry(package: dict[str, Any]) -> bool:
    return (
        package.get("ecosystem") in NON_REGISTRY_ECOSYSTEMS
        or registry_source(package.get("purl", "")) not in PUBLIC_SOURCES
    )


def _add_package(inventory: Inventory, entry: dict[str, Any], rel: str, from_lockfile: bool) -> None:
    package = entry.get("package") or {}
    if _is_non_registry(package):
        inventory.add_non_registry(
            NonRegistrySource(
                ecosystem=package.get("ecosystem", ""),
                name=package.get("name", ""),
                version=package.get("version"),
                commit=package.get("commit"),
                source=rel,
            )
        )
        return
    inventory.add(
        PackageId(package.get("ecosystem", ""), package.get("name", ""), package.get("version", "")),
        Sighting(
            rel,
            dev="dev" in (entry.get("dependency_groups") or []),
            resolution="lockfile" if from_lockfile else "deps.dev",
        ),
    )


def add_report(inventory: Inventory, report: dict[str, Any], root: Path) -> list[str]:
    """Merge osv-scanner JSON into the inventory; return the lockfiles it read (relative to root)."""
    lockfiles: list[str] = []
    for result in report.get("results") or []:
        source = result.get("source") or {}
        rel = relative_path(source.get("path", ""), root)
        from_lockfile = source.get("type") == LOCKFILE_SOURCE
        if from_lockfile and rel not in lockfiles:
            lockfiles.append(rel)
        for entry in result.get("packages") or []:
            _add_package(inventory, entry, rel, from_lockfile)
    return lockfiles
