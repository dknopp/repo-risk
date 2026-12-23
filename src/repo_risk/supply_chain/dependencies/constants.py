"""Constants of the dependencies check."""

from __future__ import annotations

import re

OSV_SCANNER = "osv-scanner"
OSV_ARGS = [
    "scan",
    "source",
    "--no-ignore",
    "--all-packages",
    "--allow-no-lockfiles",
    "--no-call-analysis=all",
    "--format",
    "json",
    "--verbosity",
    "error",
]
# 0: no vulnerabilities, 1: vulnerabilities found (or some files failed extraction); anything else is a failure
OSV_OK_EXIT_CODES = (0, 1)
EXTRACTION_ERROR = "Error during extraction"
DEFAULT_TIMEOUT = 1200
MAX_RAW = 64 << 20
TREE_LABEL = "osv-scanner-source"
STDERR_TAIL = 1500


DEPSDEV_SYSTEM = {
    "npm": "NPM",
    "PyPI": "PYPI",
    "crates.io": "CARGO",
    "Go": "GO",
    "Maven": "MAVEN",
    "NuGet": "NUGET",
    "RubyGems": "RUBYGEMS",
}
MAX_NON_REGISTRY = 500
MAX_HOOKS = 300
NOTES = (
    "Inventory by osv-scanner (lockfiles read as data; manifests without a lockfile resolved via deps.dev). "
    "direct is null: osv-scanner does not report direct vs transitive. Install-script flags of dependencies are "
    "not reported by osv-scanner. Entries with in_test_dir=true come only from test/example files. If "
    "osv_scanner.status is not ok, the inventory is unassessable."
)


# Files under these directories are tests, examples or docs: their dependencies are not shipped
TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|examples?|samples?|docs?)/", re.I)
# Never walked: VCS data, installed or vendored third-party trees
SKIP_DIRS = (".git", "node_modules", "vendor", "bower_components", ".venv", "venv")


# osv-scanner reports git dependencies under this ecosystem
NON_REGISTRY_ECOSYSTEMS = frozenset({"GIT"})
# purl `source` qualifiers that mean the public registry
PUBLIC_SOURCES = (None, "PUBLIC_REGISTRY")
LOCKFILE_SOURCE = "lockfile"


# npm lifecycle scripts that run on install, publish or pack
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")
SETUP_PY_NAME = re.compile(r"name\s*=\s*['\"]([A-Za-z0-9_.\-]+)['\"]")
