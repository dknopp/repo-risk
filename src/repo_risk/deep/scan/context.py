"""The context every deep_scan step runs in: the run, its sandbox and config, and what earlier steps left."""

from __future__ import annotations

import shutil
import urllib.parse
from dataclasses import dataclass
from typing import Any

from repo_risk.core import Run, all_dependencies, download, http_request, read_text, safe_call
from repo_risk.core.extract import safe_extract
from repo_risk.deep.sandbox import Sandbox
from repo_risk.deep.scan.constants import RELEASE_PAIR
from repo_risk.deep.scan.summaries import parse_json, safe_label
from repo_risk.tools import RunContext


def raw(run: Run, record: dict, limit: int = 64 << 20) -> str:
    """The captured stdout of a sandbox run, or "" when there is none."""
    try:
        return read_text(run.root / record["output"], limit)
    except (OSError, KeyError):
        return ""


class Deep:
    """One deep scan: the run, its sandbox and its config.

    `repo` is the full-clone volume once the full clone step succeeded, else None.
    """

    def __init__(self, run: Run, config: dict, sandbox: Sandbox) -> None:
        self.run, self.config, self.sandbox = run, config, sandbox
        self.deep = config.get("deep") or {}
        self.tools_config = self.deep.get("tools") or {}
        self.timeout = int(self.deep.get("tool_timeout_seconds", 1200))
        self.work = run.root / "deep"
        self.work.mkdir(parents=True, exist_ok=True)
        self.resolve = run.read("resolve.json", {}) or {}
        self.src_mount = [(run.src, "/src", "ro")]
        self._pairs: list | None = None
        self.repo: str | None = None

    def enabled(self, name: str) -> bool:
        """Whether the config leaves this tool turned on."""
        return self.tools_config.get(name, "on") != "off"

    def output(self, record: dict) -> Any:
        """The parsed JSON a sandbox run printed."""
        return parse_json(raw(self.run, record))

    def consumer_trees(self) -> list[dict]:
        """The resolve step's consumer trees that have files on disk."""
        return [
            item
            for item in self.resolve.get("items") or []
            if item.get("kind") == "consumer_tree" and item.get("files_dir")
        ]

    def dev_lookup(self) -> dict:
        """(name, version) -> whether that dependency is development-only."""
        return {
            (dep["name"], dep["version"]): bool(dep.get("dev_only"))
            for dep in all_dependencies(self.run, include_test=True)
        }

    def release_pairs(self) -> list:
        """Download the current and previous published release of each own package (data only)."""
        if self._pairs is None:
            releases = self.run.read("releases.json", {}) or {}
            self._pairs = [pair for package in releases.get("packages") or [] if (pair := self._release_pair(package))]
        return self._pairs

    def _release_pair(self, package: dict) -> dict | None:
        versions = [entry["version"] for entry in package.get("versions") or [] if entry.get("version")]
        current = package.get("latest")
        if not current or current not in versions or versions.index(current) == 0:
            return None
        previous = versions[versions.index(current) - 1]
        ecosystem, name = package.get("ecosystem"), package.get("name")
        label = safe_label(f"{ecosystem}-{name}")
        cap = int(self.config["acquire"]["max_artifact_mb"]) << 20
        got = {}
        for tag, version in zip(RELEASE_PAIR, (previous, current), strict=True):
            dest = self.work / "release_diff" / label / tag
            shutil.rmtree(dest, ignore_errors=True)
            url = safe_call(_artifact_url, ecosystem, name, version, default=None)
            if not url:
                break
            archive = self.run.tmp_dir / f"rd-{tag}"
            if safe_call(download, url, archive, cap, default=None) is None:
                break
            strip = 1 if ecosystem in ("npm", "crates.io") else 0
            safe_call(safe_extract, archive, dest, strip_components=strip, default=None)
            archive.unlink()
            got[tag] = dest
        if len(got) != len(RELEASE_PAIR):
            return None
        return {
            "label": label,
            "prev": got["prev"],
            "cur": got["cur"],
            "prev_version": previous,
            "cur_version": current,
        }


# -------------------------------------------------------------------- registry URLs


def _artifact_url(ecosystem: str, name: str, version: str) -> str | None:
    if ecosystem == "npm":
        package = urllib.parse.quote(name, safe="@").replace("/", "%2F")
        meta = http_request(f"https://registry.npmjs.org/{package}/{urllib.parse.quote(version)}", timeout=60)
        return (meta.get("dist") or {}).get("tarball")
    if ecosystem == "PyPI":
        meta = http_request(
            f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json", timeout=60
        )
        files = meta.get("urls") or []
        chosen = (
            next((entry for entry in files if entry.get("packagetype") == "sdist"), None)
            or next((entry for entry in files if entry.get("filename", "").endswith("-none-any.whl")), None)
            or (files[0] if files else None)
        )
        return chosen.get("url") if chosen else None
    if ecosystem == "crates.io":
        return f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    return None


@dataclass(frozen=True, kw_only=True)
class DeepContext(RunContext):
    """A RunContext for the deep_scan steps, with the scan's shared Deep state."""

    deep: Deep
