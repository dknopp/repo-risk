"""Checkpoint D data (native engine): registry and release-artifact forensics.

For each package this repo publishes (npm, PyPI, crates.io):
- publisher identity per version and changes over time
- provenance/attestations present in earlier versions but missing later
- install scripts or new dependencies introduced in a patch release
- versions with no matching tag, gitHead/VCS commit missing or on no branch
- unpublished/yanked versions and release bursts
- the latest published artifact compared file-by-file with the git tree it claims
  to come from, using git blob ids (no blobs need to be fetched)

Artifacts are downloaded with a size cap and extracted as data only (release_artifacts.py).

Usage: python -I releases.py <run_dir>
"""

from __future__ import annotations

import sys
import urllib.parse
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    Run,
    http_request,
    load_config,
    log,
    main_guard,
    own_packages,
    parse_time,
    run_from_argv,
    safe_call,
)
from release_artifacts import (  # noqa: E402
    LIFECYCLE,
    ReleaseContext,
    all_tags,
    artifact_crate,
    artifact_npm,
    artifact_pypi,
    commit_status,
    find_tag,
    is_patch_bump,
)

SECONDS_PER_DAY = 86400
BURST_SIZE = 5
NPM_RECENT, PYPI_RECENT, CRATE_RECENT = 30, 20, 20

# ------------------------------------------------------------------ npm


def _lifecycle_scripts(meta: dict) -> dict:
    scripts = meta.get("scripts") or {}
    return {key: scripts.get(key) for key in LIFECYCLE if scripts.get(key)}


def _npm_change_signals(previous: str, previous_meta: dict, version: str, meta: dict) -> list:
    signals = []
    scripts = _lifecycle_scripts(meta)
    added = set(scripts) - set(_lifecycle_scripts(previous_meta))
    patch = is_patch_bump(previous, version)
    if added:
        signals.append(
            {
                "type": "install_script_added",
                "version": version,
                "patch_release": patch,
                "hard_gate_candidate": patch,
                "detail": f"lifecycle scripts added vs {previous}: {sorted(added)} = {[scripts[key] for key in added]}",
            }
        )
    new_deps = set((meta.get("dependencies") or {}).keys()) - set((previous_meta.get("dependencies") or {}).keys())
    if patch and new_deps:
        signals.append(
            {
                "type": "dependency_added_in_patch",
                "version": version,
                "detail": f"new dependencies vs {previous}: {sorted(new_deps)[:20]}",
            }
        )
    if (previous_meta.get("dist") or {}).get("attestations") and not (meta.get("dist") or {}).get("attestations"):
        signals.append(
            {
                "type": "provenance_lost",
                "version": version,
                "detail": f"{previous} had npm provenance, {version} does not",
            }
        )
    return signals


def _npm_link_signals(run: Run, row: dict) -> list:
    version = row["version"]
    if not row["tag"] and not row["git_head"]:
        return [
            {
                "type": "no_matching_tag_or_githead",
                "version": version,
                "detail": "no git tag or gitHead links this version to the repo",
            }
        ]
    if not row["git_head"]:
        return []
    status = commit_status(run, row["git_head"])
    row["git_head_status"] = status
    if status["exists"] is False:
        return [
            {
                "type": "githead_missing",
                "version": version,
                "detail": f"gitHead {row['git_head'][:12]} does not exist in the repository",
            }
        ]
    if status["exists"] and not status["on_branches"]:
        return [
            {
                "type": "githead_not_on_branch",
                "version": version,
                "detail": f"gitHead {row['git_head'][:12]} is on no branch",
            }
        ]
    return []


def _release_burst(stamps: list) -> dict | None:
    for start in range(len(stamps)):
        end = start
        while end + 1 < len(stamps) and (stamps[end + 1] - stamps[start]).total_seconds() < SECONDS_PER_DAY:
            end += 1
        if end - start + 1 >= BURST_SIZE:
            return {
                "type": "release_burst",
                "detail": f"{end - start + 1} versions within 24h starting {stamps[start].isoformat()}",
            }
    return None


def _npm_versions(context: ReleaseContext, name: str, metadata: dict, ordered: list) -> tuple[list, list]:
    times = metadata.get("time") or {}
    versions = metadata.get("versions") or {}
    rows, signals = [], []
    publishers_seen: Counter = Counter()
    for version in ordered[:-NPM_RECENT]:
        publishers_seen[(versions[version].get("_npmUser") or {}).get("name")] += 1
    previous = None
    for version in ordered[-NPM_RECENT:]:
        meta = versions[version]
        publisher = (meta.get("_npmUser") or {}).get("name")
        row = {
            "version": version,
            "published": times.get(version),
            "publisher": publisher,
            "install_scripts": _lifecycle_scripts(meta) or None,
            "provenance": bool((meta.get("dist") or {}).get("attestations")),
            "git_head": meta.get("gitHead"),
            "tag": find_tag(context.tags, name, version),
            "deprecated": meta.get("deprecated"),
        }
        if publishers_seen and publisher not in publishers_seen:
            signals.append(
                {
                    "type": "new_publisher",
                    "version": version,
                    "detail": f"published by '{publisher}', who had not published earlier versions",
                }
            )
        if previous:
            signals += _npm_change_signals(previous, versions[previous], version, meta)
        publishers_seen[publisher] += 1
        signals += _npm_link_signals(context.run, row)
        rows.append(row)
        previous = version
    return rows, signals


def analyze_npm(context: ReleaseContext, package: dict) -> dict:
    """Publisher, script, dependency and provenance changes across an npm package's recent versions."""
    name = package["name"]
    url_name = urllib.parse.quote(name, safe="@").replace("/", "%2F")
    metadata = http_request(f"https://registry.npmjs.org/{url_name}", timeout=180, max_bytes=120 << 20)
    times = metadata.get("time") or {}
    versions = metadata.get("versions") or {}
    ordered = sorted([version for version in versions if version in times], key=lambda version: times[version])
    unpublished = [version for version in times if version not in ("created", "modified") and version not in versions]
    had_provenance = any((versions[version].get("dist") or {}).get("attestations") for version in ordered[:-1])
    rows, signals = _npm_versions(context, name, metadata, ordered)
    recent = ordered[-NPM_RECENT:]
    burst = _release_burst(sorted(parse_time(times[version]) for version in recent if parse_time(times.get(version))))
    if burst:
        signals.append(burst)
    if unpublished:
        signals.append(
            {
                "type": "unpublished_versions",
                "detail": f"versions present in history but unpublished: {unpublished[-15:]}",
            }
        )
    latest = (metadata.get("dist-tags") or {}).get("latest") or (ordered[-1] if ordered else None)
    analysis = {
        "ecosystem": "npm",
        "name": name,
        "latest": latest,
        "version_count": len(ordered),
        "maintainers": [maintainer.get("name") for maintainer in metadata.get("maintainers") or []][:30],
        "had_provenance_before_latest": had_provenance,
        "versions": rows,
        "signals": signals,
    }
    if latest:
        analysis["artifact"] = artifact_npm(context, name, latest, versions[latest])
        unexpected = (analysis["artifact"] or {}).get("unexpected_code_only_in_artifact")
        if unexpected:
            analysis["signals"].append(
                {
                    "type": "artifact_code_not_in_tree",
                    "version": latest,
                    "hard_gate_candidate": True,
                    "detail": f"{len(unexpected)} code files in the published tarball are not in the git tree",
                }
            )
    return analysis


# ------------------------------------------------------------------ PyPI


def _pypi_provenance(name: str, version: str, files: list) -> list | None:
    provenance = None
    for entry in files[:1]:
        bundle = safe_call(
            http_request,
            f"https://pypi.org/integrity/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/"
            f"{urllib.parse.quote(entry['filename'])}/provenance",
            headers={"Accept": "application/vnd.pypi.integrity.v1+json"},
            errors=None,
            label="pypi provenance",
        )
        if bundle:
            publishers = [item.get("publisher") or {} for item in bundle.get("attestation_bundles") or []]
            provenance = [
                {
                    "kind": publisher.get("kind"),
                    "repository": publisher.get("repository"),
                    "workflow": publisher.get("workflow"),
                    "environment": publisher.get("environment"),
                }
                for publisher in publishers
            ]
    return provenance


def _pypi_version_signals(context: ReleaseContext, row: dict, previous_provenance: list | None) -> list:
    version, provenance = row["version"], row["provenance"]
    signals = []
    if provenance:
        repos = {item.get("repository") for item in provenance if item.get("repository")}
        if repos and context.run.target["full_name"].lower() not in {repo.lower() for repo in repos}:
            signals.append(
                {
                    "type": "provenance_from_other_repo",
                    "version": version,
                    "detail": f"attested publisher repository {sorted(repos)}",
                }
            )
    if previous_provenance and not provenance:
        signals.append(
            {
                "type": "provenance_lost",
                "version": version,
                "detail": "previous release had a PyPI attestation, this one does not",
            }
        )
    if row["yanked"]:
        signals.append({"type": "yanked", "version": version, "detail": f"yanked: {row['yanked_reason']}"})
    if not row["tag"]:
        signals.append({"type": "no_matching_tag", "version": version, "detail": "no git tag matches this version"})
    return signals


def _pypi_artifact_signals(artifact: dict, latest: str) -> list:
    signals = []
    for kind in ("sdist", "wheel"):
        comparison = artifact.get(kind) or {}
        unexpected = comparison.get("unexpected_code_only_in_artifact") or []
        if unexpected or comparison.get("pth_files"):
            signals.append(
                {
                    "type": "artifact_code_not_in_tree",
                    "version": latest,
                    "hard_gate_candidate": True,
                    "detail": f"{kind}: {len(unexpected)} code files not in the git tree; "
                    f".pth files: {comparison.get('pth_files')}",
                }
            )
        if comparison.get("modified_code_files"):
            signals.append(
                {
                    "type": "artifact_code_differs_from_tree",
                    "version": latest,
                    "detail": f"{kind}: {len(comparison['modified_code_files'])} code files differ from "
                    "the tagged tree",
                }
            )
    return signals


def analyze_pypi(context: ReleaseContext, package: dict) -> dict:
    """Provenance, yanks and tag links across a PyPI package's recent releases, and its latest artifacts."""
    name = package["name"]
    metadata = http_request(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json", timeout=120, max_bytes=80 << 20)
    releases = metadata.get("releases") or {}

    def first_upload(version: str) -> str | None:
        stamps = [entry.get("upload_time_iso_8601") for entry in releases[version] if entry.get("upload_time_iso_8601")]
        return min(stamps) if stamps else None

    ordered = sorted([version for version in releases if releases[version] and first_upload(version)], key=first_upload)
    rows, signals = [], []
    previous_provenance = None
    for version in ordered[-PYPI_RECENT:]:
        files = releases[version]
        row = {
            "version": version,
            "uploaded": first_upload(version),
            "files": [entry["filename"] for entry in files][:8],
            "yanked": any(entry.get("yanked") for entry in files),
            "yanked_reason": next((entry.get("yanked_reason") for entry in files if entry.get("yanked")), None),
            "provenance": _pypi_provenance(name, version, files),
            "tag": find_tag(context.tags, name, version),
        }
        signals += _pypi_version_signals(context, row, previous_provenance)
        previous_provenance = row["provenance"]
        rows.append(row)
    latest = (metadata.get("info") or {}).get("version")
    analysis = {
        "ecosystem": "PyPI",
        "name": name,
        "latest": latest,
        "version_count": len(ordered),
        "versions": rows,
        "signals": signals,
    }
    if latest and releases.get(latest):
        analysis["artifact"] = artifact_pypi(context, name, latest, releases[latest])
        analysis["signals"] += _pypi_artifact_signals(analysis["artifact"] or {}, latest)
    return analysis


# ------------------------------------------------------------------ crates.io


def analyze_crate(context: ReleaseContext, package: dict) -> dict:
    """Publisher changes across a crate's recent versions, and its latest .crate compared with the tree."""
    name = package["name"]
    metadata = http_request(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}")
    owners = (
        safe_call(
            http_request,
            f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}/owners",
            errors=None,
            label="crate owners",
        )
        or {}
    )
    versions = sorted(metadata.get("versions") or [], key=lambda version: version.get("created_at") or "")
    rows, signals, seen = [], [], Counter()
    for version in versions[:-CRATE_RECENT]:
        seen[(version.get("published_by") or {}).get("login")] += 1
    for version in versions[-CRATE_RECENT:]:
        publisher = (version.get("published_by") or {}).get("login")
        if seen and publisher and publisher not in seen:
            signals.append(
                {
                    "type": "new_publisher",
                    "version": version["num"],
                    "detail": f"published by '{publisher}', who had not published earlier versions",
                }
            )
        seen[publisher] += 1
        rows.append(
            {
                "version": version["num"],
                "published": version.get("created_at"),
                "publisher": publisher,
                "yanked": version.get("yanked"),
                "tag": find_tag(context.tags, name, version["num"]),
            }
        )
    latest = (metadata.get("crate") or {}).get("max_stable_version") or (versions[-1]["num"] if versions else None)
    analysis = {
        "ecosystem": "crates.io",
        "name": name,
        "latest": latest,
        "version_count": len(versions),
        "owners": [owner.get("login") for owner in owners.get("users") or []],
        "versions": rows,
        "signals": signals,
    }
    if latest:
        comparison, artifact_signals = artifact_crate(context, name, latest)
        signals += artifact_signals
        if comparison:
            analysis["artifact"] = comparison
    return analysis


ANALYSERS = {"npm": analyze_npm, "PyPI": analyze_pypi, "crates.io": analyze_crate}


@main_guard
def main() -> None:
    """Analyse each of the project's own packages and write data/releases.json."""
    run = run_from_argv(__doc__)
    context = ReleaseContext(run, {}, load_config())
    context.tags = safe_call(all_tags, run, default={}, errors=context.errors, label="tags")
    results = []
    for package in own_packages(run)[:10]:
        analyser = ANALYSERS.get(package["ecosystem"])
        if not analyser:
            results.append(
                {
                    "ecosystem": package["ecosystem"],
                    "name": package["name"],
                    "status": "unassessable",
                    "detail": "registry forensics not implemented for this ecosystem",
                }
            )
            continue
        analysis = safe_call(
            analyser, context, package, errors=context.errors, label=f"{package['ecosystem']} {package['name']}"
        )
        if analysis:
            analysis["confirmed_own_package"] = package.get("confirmed")
            results.append(analysis)
    releases_report = {
        "packages": results,
        "hard_gate_candidates": [
            dict(signal, package=analysis.get("name"))
            for analysis in results
            for signal in analysis.get("signals", [])
            if signal.get("hard_gate_candidate")
        ],
        "errors": context.errors,
        "notes": "Artifact comparison uses git blob ids from the bare clone; files under build/dist folders are "
        "expected to differ.",
    }
    run.write("releases.json", releases_report)
    log(
        f"releases: {len(results)} packages analysed, "
        f"{len(releases_report['hard_gate_candidates'])} hard-gate candidates"
    )


if __name__ == "__main__":
    main()
