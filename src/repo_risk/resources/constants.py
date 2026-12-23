"""Statuses, kinds and limits of the resource checks."""

from __future__ import annotations

from enum import StrEnum


class ResourceStatus(StrEnum):
    """Outcome of checking one file, or all files of one resource."""

    OK = "ok"
    FLAGGED = "flagged"  # readable, but holds hidden, bidirectional or control characters
    INVALID = "invalid"
    UNAVAILABLE = "unavailable"  # the validator could not run: never the same as ok
    EXEMPT = "exempt"
    ABSENT = "absent"


class ResourceKind(StrEnum):
    """How a resource is checked."""

    REPORT = "report"
    ON_WRITE = "on_write"
    TEXT = "text"
    TOOL_JSON = "tool_json"
    REPO_JSON = "repo_json"
    OSV_SCANNER = "osv_scanner"
    CYCLONEDX = "cyclonedx"
    LOCKFILE = "lockfile"
    EXEMPT = "exempt"


class FlagKind(StrEnum):
    """Why a character is flagged."""

    BIDI_CONTROL = "bidi_control"
    INVISIBLE_FORMAT = "invisible_format"
    CONTROL = "control"
    LINE_SEPARATOR = "line_separator"
    VARIATION_SELECTOR = "variation_selector"
    REPLACEMENT_CHARACTER = "replacement_character"


MIB = 1 << 20

# Size caps in bytes, each mirroring what its producer can write (character caps x 4, the UTF-8 worst case).
BASE_CAPS: dict[str, int] = {
    "repo_json": 128 * MIB,  # repo-risk's own JSON; no producer constant
    "findings": 8 * MIB,  # an agent's final message
    "osv_raw": 4 * 64 * MIB,  # scripts/dependencies/sources.py MAX_RAW (characters)
    "zizmor_raw": 4 * 32 * MIB,  # repo_risk/tools/base.py RAW_OUTPUT_LIMIT (characters)
    "scanner_raw": 64 * MIB,  # scripts/scanners.py MAX_OUT is 3 Mi characters; repo-forensics has no cap
    "deep_raw": 64 * MIB,  # scripts/sandbox.py MAX_OUT (bytes)
    "sbom": 256 * MIB,  # scripts/deep_scan.py reads the Syft SBOM with this cap
    "lockfile": 64 * MIB,  # resolved lockfiles
    "quarantined": 4 * 128 * MIB,  # originals of repo_json files
}

DIFF_TRAILER_BYTES = 1024  # the "diff truncated" line scripts/history.py appends
MAX_ERRORS = 20
MAX_FLAGS = 100
ERROR_TEXT_LIMIT = 300
REPORT_NAME = "resource_validation.json"
REPORT_PATH = f"data/{REPORT_NAME}"
REPORT_SCHEMA_VERSION = 1
