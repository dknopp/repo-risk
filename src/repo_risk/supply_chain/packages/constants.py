"""Constants of the packages check."""

from __future__ import annotations

DEPSDEV = "https://api.deps.dev/v3"
SYS_TO_OSV = {
    "NPM": "npm",
    "PYPI": "PyPI",
    "CARGO": "crates.io",
    "GO": "Go",
    "MAVEN": "Maven",
    "NUGET": "NuGet",
    "RUBYGEMS": "RubyGems",
}
OSV_TO_SYS = {osv: system for system, osv in SYS_TO_OSV.items()}
MAX_OWN_PACKAGES = 15
OTHER_PACKAGES_NOTE = (
    "Republished copies or forks whose metadata points at this repo. Not analysed; "
    "a large number of look-alikes can indicate typosquatting around a popular package."
)
NOTES = "Dependency graph resolved by deps.dev for the latest published version of each own package."
