"""Readers for project files: the packages a project publishes and its build/install hooks.

No dependency tool reports these, so they are read here, as data only (JSON/TOML parsing or a
regular expression; nothing is executed). A reader is a function that gets one file's path
(relative to the source root) and text, and records what it finds in a ProjectFacts.

To support a new kind of project file, write one reader and register it by file name:

    @reads("pom.xml")
    def read_pom(rel: str, text: str, facts: ProjectFacts) -> None:
        ...

A reader may raise ValueError (which includes JSON and TOML decode errors) on a malformed
file; the caller records it as a parse error and carries on.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable

from .model import BuildHook, OwnPackage, ProjectFacts

ProjectFileReader = Callable[[str, str, ProjectFacts], None]

# File name -> the reader for it
READERS: dict[str, ProjectFileReader] = {}

# npm lifecycle scripts that run on install, publish or pack
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")
SETUP_PY_NAME = re.compile(r"name\s*=\s*['\"]([A-Za-z0-9_.\-]+)['\"]")


def reads(*file_names: str) -> Callable[[ProjectFileReader], ProjectFileReader]:
    """Register a reader for files with these exact names; a name can have only one reader."""

    def register(reader: ProjectFileReader) -> ProjectFileReader:
        for file_name in file_names:
            if file_name in READERS:
                raise ValueError(f"{file_name} already has a reader: {READERS[file_name].__name__}")
            READERS[file_name] = reader
        return reader

    return register


@reads("package.json")
def read_package_json(rel: str, text: str, facts: ProjectFacts) -> None:
    """npm: the package itself (unless private) and its install/publish lifecycle scripts."""
    manifest = json.loads(text)
    scripts = manifest.get("scripts") or {}
    found = {key: scripts[key] for key in LIFECYCLE if key in scripts}
    if found:
        facts.hooks.append(BuildHook(rel, {"ecosystem": "npm", "scripts": found}))
    if manifest.get("name") and not manifest.get("private"):
        facts.own.append(OwnPackage("npm", manifest["name"], manifest.get("version"), rel))


@reads("pyproject.toml")
def read_pyproject(rel: str, text: str, facts: ProjectFacts) -> None:
    """Python: the package (PEP 621 or Poetry) and its build system."""
    manifest = tomllib.loads(text)
    project = manifest.get("project") or {}
    poetry = (manifest.get("tool") or {}).get("poetry") or {}
    name = project.get("name") or poetry.get("name")
    if name:
        facts.own.append(OwnPackage("PyPI", name, project.get("version") or poetry.get("version"), rel))
    build_system = manifest.get("build-system") or {}
    if build_system:
        details = {
            "ecosystem": "PyPI",
            "build_backend": build_system.get("build-backend"),
            "requires": build_system.get("requires"),
        }
        facts.hooks.append(BuildHook(rel, details))


@reads("setup.py")
def read_setup_py(rel: str, text: str, facts: ProjectFacts) -> None:
    """setup.py runs on install: a hook, and the package name if it is a plain string literal."""
    facts.hooks.append(BuildHook(rel, {"kind": "setup.py"}))
    match = SETUP_PY_NAME.search(text)
    if match:
        facts.own.append(OwnPackage("PyPI", match.group(1), None, rel))


@reads("Cargo.toml")
def read_cargo_toml(rel: str, text: str, facts: ProjectFacts) -> None:
    """Rust: the crate, unless it is marked publish = false."""
    package = tomllib.loads(text).get("package") or {}
    if package.get("name") and package.get("publish", True) is not False:
        version = package.get("version")
        facts.own.append(OwnPackage("crates.io", package["name"], version if isinstance(version, str) else None, rel))


@reads("build.rs", "binding.gyp", "setup.cfg")
def read_build_script(rel: str, _text: str, facts: ProjectFacts) -> None:
    """A file that drives a build: recorded as a hook for the reviewer to open."""
    facts.hooks.append(BuildHook(rel, {"kind": rel.rsplit("/", 1)[-1]}))
