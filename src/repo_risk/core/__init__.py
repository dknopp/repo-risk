"""Shared core of repo-risk.

Standard library plus jsonschema (hash-locked), used only to validate repo-risk's own JSON. Nothing here
ever imports, executes or evaluates content from the target repository: repo files are opened as bytes/text
data only.
"""

from __future__ import annotations

from repo_risk.core.cli import main_guard, run_from_argv
from repo_risk.core.config import load_config
from repo_risk.core.constants import (
    BINARY_SHARE,
    HTTP_FORBIDDEN,
    HTTP_RETRYABLE,
    MAX_RETRY_WAIT,
    SECONDS_PER_DAY,
    USER_AGENT,
    WINDOWS_LONG_PATH,
)
from repo_risk.core.deps import all_dependencies, own_packages
from repo_risk.core.files import (
    SKIP_DIRS,
    git_blob_sha1,
    is_binary_bytes,
    long_path,
    read_text,
    sha256_file,
    walk_files,
)
from repo_risk.core.git import git, hardened_git_env, hardened_git_flags, has_history
from repo_risk.core.http import HttpError, download, gh_get, gh_headers, gh_paged, github_token, http_request
from repo_risk.core.logs import LOGGER, log, safe_call
from repo_risk.core.paths import DEFAULT_CONFIG, PLUGIN_ROOT, USER_CONFIG
from repo_risk.core.run import Run, Status, write_json
from repo_risk.core.targets import GITHUB_RE, parse_github
from repo_risk.core.timestamps import days_between, now_iso, parse_time

__all__ = [
    "BINARY_SHARE",
    "DEFAULT_CONFIG",
    "GITHUB_RE",
    "HTTP_FORBIDDEN",
    "HTTP_RETRYABLE",
    "HttpError",
    "LOGGER",
    "MAX_RETRY_WAIT",
    "PLUGIN_ROOT",
    "Run",
    "SECONDS_PER_DAY",
    "SKIP_DIRS",
    "Status",
    "USER_AGENT",
    "USER_CONFIG",
    "WINDOWS_LONG_PATH",
    "all_dependencies",
    "days_between",
    "download",
    "gh_get",
    "gh_headers",
    "gh_paged",
    "git",
    "git_blob_sha1",
    "github_token",
    "hardened_git_env",
    "hardened_git_flags",
    "has_history",
    "http_request",
    "is_binary_bytes",
    "load_config",
    "log",
    "long_path",
    "main_guard",
    "now_iso",
    "own_packages",
    "parse_github",
    "parse_time",
    "read_text",
    "run_from_argv",
    "safe_call",
    "sha256_file",
    "walk_files",
    "write_json",
]
