"""Constants of the releases check."""

from __future__ import annotations

import re

SECONDS_PER_DAY = 86400
BURST_SIZE = 5
NPM_RECENT, PYPI_RECENT, CRATE_RECENT = 30, 20, 20

CODE_EXT = re.compile(
    r"\.(js|cjs|mjs|jsx|ts|tsx|py|pyw|pth|sh|bash|ps1|bat|cmd|rb|php|pl|lua|go|rs|c|cc|cpp|h|java|kt|cs|node|so"
    r"|dll|dylib|exe|wasm|pyc)$",
    re.I,
)
EXPECTED_BUILD = re.compile(
    r"(^|/)(dist|build|lib|cjs|esm|es|umd|out|types|typings|\.next|target|_build|bundles?)/|\.min\.(js|css)$|"
    r"\.d\.ts$|\.map$|"
    r"(^|/)(PKG-INFO|setup\.cfg|\.cargo_vcs_info\.json|Cargo\.toml\.orig|Cargo\.lock|RECORD|WHEEL|METADATA|"
    r"entry_points\.txt|top_level\.txt|INSTALLER|REQUESTED|direct_url\.json)$|\.egg-info/|\.dist-info/",
    re.I,
)
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")
TAG_FIELDS = 3  # name, object, peeled object (also: mode, type, id in ls-tree)
MAX_PACKAGES = 10
NOTES = (
    "Artifact comparison uses git blob ids from the bare clone; files under build/dist folders are expected to differ."
)
