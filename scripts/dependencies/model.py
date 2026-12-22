"""The dependency inventory and the project facts, as written to data/dependencies.json."""

from __future__ import annotations

import re
from dataclasses import astuple, dataclass, field
from typing import Any

# Files under these directories are tests, examples or docs: their dependencies are not shipped
TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|examples?|samples?|docs?)/", re.I)
# Never walked: VCS data, installed or vendored third-party trees
SKIP_DIRS = (".git", "node_modules", "vendor", "bower_components", ".venv", "venv")


def in_test_dir(path: str) -> bool:
    """Whether a path (relative to the source root) is under a test, example or docs directory."""
    return bool(TEST_DIR.search(path))


@dataclass(frozen=True)
class PackageId:
    """A package version as a dependency tool names it."""

    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True)
class Sighting:
    """One place a dependency was seen, and what that place says about it."""

    source: str
    direct: bool = False
    dev: bool = False
    resolution: str | None = None


@dataclass
class Dependency:
    """One package version, merged across every file it was seen in."""

    package: PackageId
    sources: list[str] = field(default_factory=list)
    direct: bool | None = None
    dev_only: bool = True
    in_test_dir: bool = True
    resolution: str | None = None

    def record(self, sighting: Sighting) -> None:
        """Merge one sighting: dev-only and test-only stay true only if every sighting is."""
        if sighting.source not in self.sources:
            self.sources.append(sighting.source)
        if sighting.direct:
            self.direct = True
        if not sighting.dev:
            self.dev_only = False
        if not in_test_dir(sighting.source):
            self.in_test_dir = False
        if self.resolution is None:
            self.resolution = sighting.resolution

    def to_json(self) -> dict[str, Any]:
        """The dependencies.json record."""
        record: dict[str, Any] = {
            "ecosystem": self.package.ecosystem,
            "name": self.package.name,
            "version": self.package.version,
            "sources": self.sources,
            "direct": self.direct,
            "dev_only": self.dev_only,
            "in_test_dir": self.in_test_dir,
        }
        if self.resolution is not None:
            record["resolution"] = self.resolution
        return record


@dataclass(frozen=True)
class NonRegistrySource:
    """A dependency fetched from git or another non-registry location."""

    ecosystem: str
    name: str
    version: str | None
    commit: str | None
    source: str

    def to_json(self) -> dict[str, Any]:
        """The dependencies.json record."""
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "commit": self.commit,
            "source": self.source,
        }


class Inventory:
    """Dependencies keyed by (ecosystem, name, version), plus non-registry sources."""

    def __init__(self) -> None:
        self._deps: dict[PackageId, Dependency] = {}
        self._non_registry: list[NonRegistrySource] = []

    def add(self, package: PackageId, sighting: Sighting) -> None:
        """Record one sighting of a package; entries without a name or version are ignored."""
        if not package.name or not package.version:
            return
        self._deps.setdefault(package, Dependency(package)).record(sighting)

    def add_non_registry(self, entry: NonRegistrySource) -> None:
        """Record a git or other non-registry dependency."""
        self._non_registry.append(entry)

    def sorted_deps(self) -> list[dict[str, Any]]:
        """Every dependency record, in a stable order."""
        ordered = sorted(self._deps.values(), key=lambda dep: astuple(dep.package))
        return [dependency.to_json() for dependency in ordered]

    @property
    def non_registry_sources(self) -> list[dict[str, Any]]:
        """Every non-registry dependency record, in the order seen."""
        return [entry.to_json() for entry in self._non_registry]


@dataclass(frozen=True)
class OwnPackage:
    """A package the project itself publishes, as named in one of its manifests."""

    ecosystem: str
    name: str
    version: str | None
    manifest: str

    def to_json(self) -> dict[str, Any]:
        """The dependencies.json record."""
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version, "manifest": self.manifest}


@dataclass(frozen=True)
class BuildHook:
    """A file or script that runs code at build or install time."""

    file: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        """The dependencies.json record."""
        return {"file": self.file, **self.details}


@dataclass
class ProjectFacts:
    """What the project's own files say that no tool reports: its packages and build hooks."""

    own: list[OwnPackage] = field(default_factory=list)
    hooks: list[BuildHook] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def own_packages(self) -> list[dict[str, Any]]:
        """Own packages outside test/example directories, first sighting of each name kept."""
        seen: set[tuple[str, str]] = set()
        unique = []
        for package in self.own:
            key = (package.ecosystem, package.name)
            if in_test_dir(package.manifest) or key in seen:
                continue
            seen.add(key)
            unique.append(package.to_json())
        return unique

    def hook_records(self) -> list[dict[str, Any]]:
        """Every build/install hook record."""
        return [hook.to_json() for hook in self.hooks]
