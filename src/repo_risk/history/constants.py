"""Patterns, weights and thresholds of the history check and its tag forensics."""

from __future__ import annotations

import re

SENSITIVE = [
    (
        "ci_workflow",
        re.compile(
            r"^\.github/(workflows|actions)/|^\.gitlab-ci\.yml$|^\.circleci/|^azure-pipelines|^\.travis\.yml$"
            r"|^Jenkinsfile$|^\.buildkite/",
            re.I,
        ),
    ),
    (
        "build_system",
        re.compile(
            r"(^|/)(configure(\.ac|\.in)?|Makefile(\.am|\.in)?|CMakeLists\.txt|[^/]*\.cmake|[^/]*\.m4|meson\.build"
            r"|build\.rs|binding\.gyp|"
            r"setup\.py|setup\.cfg|pyproject\.toml|BUILD(\.bazel)?|WORKSPACE|[^/]*\.bzl|build\.gradle(\.kts)?|pom\.xml|"
            r"Rakefile|[^/]*\.gemspec|conanfile\.py|Dockerfile[^/]*|build\.(sh|ps1|bat|cmd))$",
            re.I,
        ),
    ),
    (
        "install_hook",
        re.compile(
            r"(^|/)(install|preinstall|postinstall|setup)\.(js|cjs|mjs|sh|ps1|py)$|(^|/)scripts/(install|post|pre)",
            re.I,
        ),
    ),
    (
        "package_manifest",
        re.compile(
            r"(^|/)(package\.json|Cargo\.toml|go\.mod|composer\.json|Gemfile|requirements[^/]*\.txt|[^/]*\.csproj"
            r"|pubspec\.yaml)$",
            re.I,
        ),
    ),
    (
        "lockfile",
        re.compile(
            r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock"
            r"|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock)$",
            re.I,
        ),
    ),
    (
        "registry_config",
        re.compile(
            r"(^|/)(\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.cargo/config(\.toml)?|nuget\.config|\.gemrc"
            r"|bunfig\.toml)$",
            re.I,
        ),
    ),
    ("git_attributes", re.compile(r"(^|/)(\.gitattributes|\.gitmodules|\.lfsconfig)$", re.I)),
    (
        "governance",
        re.compile(
            r"(^|/)(CODEOWNERS|MAINTAINERS(\.md)?|OWNERS|SECURITY\.md|GOVERNANCE\.md|\.github/FUNDING\.yml"
            r"|\.github/dependabot\.yml|renovate\.json)$",
            re.I,
        ),
    ),
    (
        "binary_fixture",
        re.compile(
            r"(^|/)(tests?|testdata|test_data|fixtures?)/.*\.(xz|lzma|gz|bz2|zst|zip|7z|bin|dat|so|dll|exe|o|a|pyc"
            r"|wasm|jar|class)$",
            re.I,
        ),
    ),
    (
        "agent_instructions",
        re.compile(
            r"(^|/)(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.mcp\.json|copilot-instructions\.md"
            r"|SKILL\.md)$|(^|/)\.(claude|cursor|codex|gemini)/",
            re.I,
        ),
    ),
    ("prebuilt_binary", re.compile(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class)$", re.I)),
]
WEIGHT = {
    "ci_workflow": 3,
    "build_system": 3,
    "install_hook": 4,
    "registry_config": 4,
    "git_attributes": 3,
    "binary_fixture": 4,
    "prebuilt_binary": 3,
    "governance": 2,
    "agent_instructions": 2,
    "package_manifest": 1,
    "lockfile": 1,
}
NEW_BINARY = re.compile(r"\.(exe|dll|so|dylib|node|wasm|pyc|jar|class|xz|lzma|bin)$", re.I)
WEBFLOW = {"noreply@github.com", "web-flow@github.com"}
FS, RS = "\x1f", "\x1e"
LOG_FIELDS = ["%H", "%P", "%an", "%ae", "%aI", "%cn", "%ce", "%cI", "%s"]
NAME_STATUS_FIELDS = 2
SIGNAL_THRESHOLD = 3
# authored this many days before it was committed is unusual
LATE_COMMIT_DAYS = 60
MIN_REVIEWED_COMMITS = 30
COMMIT_FIELDS = (
    "sha",
    "author_name",
    "author_login",
    "author_date",
    "commit_date",
    "committer_name",
    "subject",
    "verified",
    "sensitive_categories",
    "triage_score",
)

# Tag forensics and the Software Heritage comparison
SWH = "https://archive.softwareheritage.org/api/1"
TAG_FIELDS = 7
# An older snapshot is one at least this many days before the newest
OLD_SNAPSHOT_DAYS = 180
SWH_PAGE_SIZE = 100
SWH_MAX_VISITS = 40
# `git merge-base --is-ancestor` exits 1 when the commit is not an ancestor
NOT_ANCESTOR = 1
TAG_PREFIX = "refs/tags/"
