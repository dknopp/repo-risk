"""Pinned, hash-verified binary tools for the host (lite-mode checks that only read files).

Tools published on PyPI are pinned in uv.lock. Tools released only as binaries are listed in
config/host-tools.json: one exact version per tool, and for each OS/CPU an HTTPS URL on
github.com, the expected size and the SHA-256. A tool is downloaded once into
~/.repo-risk/tools/<name>/<version>/ (override with REPO_RISK_TOOLS_DIR), checked against its
hash before it is moved into place, and checked again every time a collector asks for it, so a
binary that was replaced or corrupted after install is never run. A tool that is missing for
this platform, fails its download or fails its hash makes the calling check unassessable.

Usage:
  python -I host_tools.py install [name ...]   download and verify (default: every tool)
  python -I host_tools.py status               show each tool's state on this machine
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import PLUGIN_ROOT, HttpError, download, log, sha256_file  # noqa: E402

MANIFEST = PLUGIN_ROOT / "config" / "host-tools.json"
ALLOWED_HOST = "github.com"
SYSTEMS = {"win32": "windows", "linux": "linux", "darwin": "darwin"}
MACHINES = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


class ToolError(RuntimeError):
    """A host tool is unavailable: unsupported platform, failed download or failed hash."""


@dataclass(frozen=True)
class ToolAsset:
    """One tool's pinned binary for one platform."""

    name: str
    version: str
    url: str
    sha256: str
    size: int

    @property
    def path(self) -> Path:
        """Where the verified binary lives once installed."""
        suffix = ".exe" if self.url.endswith(".exe") else ""
        return tools_dir() / self.name / self.version / f"{self.name}{suffix}"

    def is_verified(self) -> bool:
        """True when the installed binary exists and still matches its pinned hash."""
        return self.path.is_file() and sha256_file(self.path) == self.sha256

    def install(self) -> Path:
        """Download, verify and move the binary into place; return its path."""
        # per-process name: collectors run in parallel and may install the same tool at once
        partial = self.path.with_name(f"{self.path.name}.{os.getpid()}.partial")
        partial.parent.mkdir(parents=True, exist_ok=True)
        try:
            download(self.url, partial, max_bytes=self.size)
        except (HttpError, OSError) as error:
            partial.unlink(missing_ok=True)
            raise ToolError(f"{self.name}: download failed: {error}") from error
        actual = sha256_file(partial)
        if partial.stat().st_size != self.size or actual != self.sha256:
            partial.unlink(missing_ok=True)
            raise ToolError(f"{self.name}: SHA-256 mismatch (expected {self.sha256}, got {actual}); not installed")
        if os.name != "nt":
            partial.chmod(0o755)
        try:
            partial.replace(self.path)
        except OSError as error:
            # on Windows a binary another collector is running cannot be replaced; theirs is fine if it verifies
            partial.unlink(missing_ok=True)
            if not self.is_verified():
                raise ToolError(f"{self.name}: could not move the verified download into place: {error}") from error
        return self.path


def tools_dir() -> Path:
    """The folder host tools are installed into."""
    override = os.environ.get("REPO_RISK_TOOLS_DIR")
    return Path(override) if override else Path.home() / ".repo-risk" / "tools"


def platform_key() -> str:
    """This machine as a manifest platform key, e.g. windows-amd64 or darwin-arm64."""
    system = next((name for prefix, name in SYSTEMS.items() if sys.platform.startswith(prefix)), sys.platform)
    machine = MACHINES.get(platform.machine().lower(), platform.machine().lower())
    return f"{system}-{machine}"


def load_manifest(path: Path = MANIFEST) -> dict:
    """The pinned tool list, after checking that every entry is well formed."""
    tools = json.loads(path.read_text(encoding="utf-8"))["tools"]
    for name, tool in tools.items():
        for key, entry in tool["platforms"].items():
            url = urllib.parse.urlsplit(entry["url"])
            if url.scheme != "https" or url.hostname != ALLOWED_HOST:
                raise ToolError(f"{name} {key}: download URL must be https://{ALLOWED_HOST}/")
            sha = entry["sha256"]
            if len(sha) != hashlib.sha256().digest_size * 2 or any(char not in "0123456789abcdef" for char in sha):
                raise ToolError(f"{name} {key}: sha256 must be 64 lowercase hex characters")
            if not isinstance(entry["size"], int) or entry["size"] <= 0:
                raise ToolError(f"{name} {key}: size must be a positive integer")
    return tools


def asset(name: str, manifest: dict | None = None) -> ToolAsset:
    """The pinned binary of a tool for this machine."""
    tools = load_manifest() if manifest is None else manifest
    if name not in tools:
        raise ToolError(f"{name}: not in {MANIFEST.name}")
    tool = tools[name]
    entry = tool["platforms"].get(platform_key())
    if not entry:
        raise ToolError(f"{name}: no pinned build for {platform_key()}")
    return ToolAsset(name, tool["version"], entry["url"], entry["sha256"], entry["size"])


def ensure(name: str) -> Path:
    """Path of a verified binary for the tool, installing it first if needed. Raises ToolError."""
    pinned = asset(name)
    if pinned.is_verified():
        return pinned.path
    if pinned.path.exists():
        log(f"{name}: installed binary no longer matches its pinned hash; reinstalling")
    log(f"{name}: installing {pinned.version} for {platform_key()}")
    return pinned.install()


def _status(names: list[str]) -> None:
    for name in names:
        try:
            pinned = asset(name)
        except ToolError as error:
            log(str(error))
            continue
        state = "verified" if pinned.is_verified() else "not installed or modified"
        log(f"{name} {pinned.version} ({platform_key()}): {state} at {pinned.path}")


def main() -> None:
    """Install or report the pinned host tools."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["install", "status"])
    parser.add_argument("names", nargs="*", help="tools to act on (default: all)")
    args = parser.parse_args()
    names = args.names or sorted(load_manifest())
    if args.command == "status":
        _status(names)
        return
    failed = False
    for name in names:
        try:
            log(f"{name}: verified at {ensure(name)}")
        except ToolError as error:
            log(str(error))
            failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
