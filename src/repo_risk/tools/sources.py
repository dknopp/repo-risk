"""Where an external tool comes from: a uv.lock package or a config/host-tools.json entry."""

from __future__ import annotations

import json
import shutil
import sys
import tomllib
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from repo_risk.core import PLUGIN_ROOT


class ToolUnavailableError(Exception):
    """The tool cannot be found or installed; the message says why."""


class SourceKind(StrEnum):
    """The file that pins a tool's version."""

    UV_LOCK = "uv.lock"
    HOST_TOOLS = "config/host-tools.json"
    USER_INSTALLED = "user-installed"  # not pinned by repo-risk


class ToolSource(ABC):
    """A pinned tool: its version and how to find its executable."""

    @property
    @abstractmethod
    def name(self) -> str:
        """The program's name."""

    @property
    @abstractmethod
    def kind(self) -> SourceKind:
        """The file that pins the tool."""

    @abstractmethod
    def pinned_version(self) -> str | None:
        """The version the pin file records, or None when the tool is not pinned there."""

    @abstractmethod
    def locate(self) -> Path:
        """The executable; raises ToolUnavailableError when there is none."""


@dataclass(frozen=True)
class UvLockPackage(ToolSource):
    """A Python package pinned in uv.lock, whose executable is installed beside this interpreter."""

    package: str
    lock_file: Path = PLUGIN_ROOT / "uv.lock"

    @property
    def name(self) -> str:
        """The package's name, which is also its executable's."""
        return self.package

    @property
    def kind(self) -> SourceKind:
        """Pinned in uv.lock."""
        return SourceKind.UV_LOCK

    def pinned_version(self) -> str | None:
        """The package's version in uv.lock, or None."""
        lock = tomllib.loads(self.lock_file.read_text(encoding="utf-8"))
        for package in lock.get("package", []):
            if package.get("name") == self.package:
                return package.get("version")
        return None

    def locate(self) -> Path:
        """The executable beside this interpreter (the repo-risk venv), never one from PATH."""
        found = shutil.which(self.package, path=str(Path(sys.executable).parent))
        if not found:
            raise ToolUnavailableError(
                f"{self.package} is not installed beside this Python; run the scripts with `uv run --locked`"
            )
        return Path(found)


@dataclass(frozen=True)
class HostToolsEntry(ToolSource):
    """A binary pinned in config/host-tools.json; `ensure` installs or finds it (scripts/host_tools.ensure)."""

    tool: str
    ensure: Callable[[str], Path]
    manifest: Path = PLUGIN_ROOT / "config" / "host-tools.json"

    @property
    def name(self) -> str:
        """The tool's name in the manifest."""
        return self.tool

    @property
    def kind(self) -> SourceKind:
        """Pinned in config/host-tools.json."""
        return SourceKind.HOST_TOOLS

    def pinned_version(self) -> str | None:
        """The tool's version in the manifest, or None."""
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        return (manifest.get("tools", {}).get(self.tool) or {}).get("version")

    def locate(self) -> Path:
        """The verified executable, installed if needed."""
        try:
            return Path(self.ensure(self.tool))
        except (RuntimeError, OSError) as error:
            raise ToolUnavailableError(str(error)) from error


@dataclass(frozen=True)
class UserInstalled(ToolSource):
    """An optional tool the user installs: found on PATH, not pinned, and unassessable when missing.

    Unpinned only to keep today's behaviour until the user's check review; tests/test_checks.py lists
    every tool allowed to use this source.
    """

    program: str
    commands: tuple[str, ...]  # names looked up on PATH, in order

    @property
    def name(self) -> str:
        """The program's name."""
        return self.program

    @property
    def kind(self) -> SourceKind:
        """Installed by the user."""
        return SourceKind.USER_INSTALLED

    def pinned_version(self) -> str | None:
        """Always None: repo-risk pins no version."""
        return None

    def locate(self) -> Path:
        """The first of the command names found on PATH."""
        for command in self.commands:
            if found := shutil.which(command):
                return Path(found)
        raise ToolUnavailableError(f"{self.program} is not installed (looked for {', '.join(self.commands)} on PATH)")
