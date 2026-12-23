"""Every resource a checkpoint agent reads, and how it is checked. The first matching entry wins."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from repo_risk.resources.constants import ResourceKind

LITE = frozenset({"lite", "deep"})
DEEP = frozenset({"deep"})
SCORE = frozenset({"score"})
ALL = LITE | SCORE

REDUCER = frozenset({"rr-reducer"})
CHECKPOINT_AGENTS = frozenset(
    {
        "rr-advisories",
        "rr-code-malware",
        "rr-commit-forensics",
        "rr-contributors",
        "rr-dependencies",
        "rr-release-diff",
        "rr-reputation",
        "rr-sbom",
        "rr-stability",
    }
)
OSV_READERS = frozenset({"rr-advisories", "rr-dependencies", "rr-sbom"})
ZIZMOR_READERS = frozenset({"rr-code-malware", "rr-commit-forensics", "rr-stability"})
SCANNER_READERS = frozenset({"rr-code-malware", "rr-commit-forensics"})
DEEP_RAW_READERS = ZIZMOR_READERS | {"rr-dependencies", "rr-release-diff", "rr-sbom"}
SOURCE_READERS = frozenset({"rr-advisories", "rr-code-malware", "rr-dependencies", "rr-release-diff", "rr-stability"})


@dataclass(frozen=True)
class ResourceSpec:
    """One type of resource."""

    key: str
    pattern: str  # run-relative POSIX glob; fnmatch's * also matches /
    kind: ResourceKind
    stages: frozenset[str]
    readers: frozenset[str]  # agents/<name>.md stems
    validator: str  # for people reading the report
    schema: str | None = None  # name in vendor/schemas/manifest.json
    cap: str | None = None  # key into ValidationContext.caps
    reason: str | None = None  # why the files are not checked here


def _exempt(key: str, pattern: str, readers: frozenset[str], reason: str) -> ResourceSpec:
    return ResourceSpec(key, pattern, ResourceKind.EXEMPT, ALL, readers, "none", reason=reason)


def _text(key: str, pattern: str, stages: frozenset[str], readers: frozenset[str]) -> ResourceSpec:
    validator = "size cap, strict UTF-8, hidden/bidi/control characters"
    cap = {"quarantined_original": "quarantined", "scanner_text": "scanner_raw", "agent_findings": "findings"}
    return ResourceSpec(key, pattern, ResourceKind.TEXT, stages, readers, validator, cap=cap.get(key, key))


def _json(key: str, pattern: str, readers: frozenset[str], cap: str) -> ResourceSpec:
    kind = ResourceKind.REPO_JSON if key == "repo_json" else ResourceKind.TOOL_JSON
    return ResourceSpec(key, pattern, kind, LITE, readers, "strict UTF-8 and JSON, string flags", cap=cap)


RESOURCES: tuple[ResourceSpec, ...] = (
    ResourceSpec(
        "resource_report",
        "data/resource_validation.json",
        ResourceKind.REPORT,
        ALL,
        CHECKPOINT_AGENTS | REDUCER,
        "schemas/data/resource_validation.schema.json on write",
    ),
    ResourceSpec(
        "scored_output",
        "data/scored.json",
        ResourceKind.ON_WRITE,
        ALL,
        REDUCER,
        "schemas/data/scored.schema.json on write",
        reason=(
            "validated against schemas/data/scored.schema.json when score.py writes it; "
            "its text comes from findings/*.json and data/*.json, checked here"
        ),
    ),
    _text("quarantined_original", "data/invalid/*", ALL, frozenset()),
    _text("commit_diff", "data/diffs/*.patch", LITE, frozenset({"rr-commit-forensics"})),
    ResourceSpec(
        "osv_scanner_report",
        "data/scanner_raw/osv-scanner-*.json",
        ResourceKind.OSV_SCANNER,
        LITE,
        OSV_READERS,
        "strict UTF-8 and JSON, string flags, every vulnerability against the OSV schema",
        schema="osv",
        cap="osv_raw",
    ),
    _json("zizmor_report", "data/scanner_raw/zizmor.json", ZIZMOR_READERS, "zizmor_raw"),
    _json("scanner_json", "data/scanner_raw/*.json", SCANNER_READERS, "scanner_raw"),
    _text("scanner_text", "data/scanner_raw/*", LITE, SCANNER_READERS),
    _text("deep_raw", "data/deep_raw/*.out", DEEP, DEEP_RAW_READERS),
    _json("repo_json", "data/*.json", CHECKPOINT_AGENTS, "repo_json"),
    _text("agent_findings", "findings/*.json", SCORE, REDUCER),
    ResourceSpec(
        "cyclonedx_sbom",
        "deep/sbom/*.cdx.json",
        ResourceKind.CYCLONEDX,
        DEEP,
        frozenset({"rr-sbom"}),
        "strict UTF-8 and JSON, CycloneDX schema, string flags",
        schema="cyclonedx",
        cap="sbom",
    ),
    ResourceSpec(
        "resolved_lockfile",
        "resolved/**",
        ResourceKind.LOCKFILE,
        DEEP,
        frozenset({"rr-sbom"}),
        "text checks and a json or tomllib parse",
        cap="lockfile",
    ),
    _exempt(
        "target_source",
        "src/**",
        SOURCE_READERS,
        "the project under analysis; hidden Unicode is surfaced by data/inventory.json",
    ),
    _exempt("target_artifacts", "artifacts/**", frozenset({"rr-code-malware"}), "published package under analysis"),
    _exempt(
        "release_trees", "deep/release_diff/**", frozenset({"rr-release-diff"}), "extracted releases under analysis"
    ),
    _exempt(
        "consumer_trees", "resolve/**", frozenset({"rr-release-diff"}), "installed third-party trees under analysis"
    ),
)


def spec_for(rel: str) -> ResourceSpec | None:
    """The entry for a run-relative POSIX path."""
    return next((spec for spec in RESOURCES if fnmatchcase(rel, spec.pattern)), None)


def files_for(spec: ResourceSpec, root: Path) -> list[Path]:
    """The files of a run that this entry checks; none for entries checked elsewhere or not at all."""
    if spec.kind in (ResourceKind.REPORT, ResourceKind.ON_WRITE, ResourceKind.EXEMPT):
        return []
    prefix = spec.pattern.removesuffix("/**")
    found = (root / prefix).rglob("*") if prefix != spec.pattern else root.glob(spec.pattern)
    return sorted(
        path
        for path in found
        if (path.is_file() or path.is_symlink()) and spec_for(path.relative_to(root).as_posix()) is spec
    )
