"""npm: publisher, script, dependency and provenance changes across recent versions."""

from __future__ import annotations

import urllib.parse
from collections import Counter

from repo_risk.core import Run, http_request, parse_time
from repo_risk.supply_chain.releases.artifacts import (
    ReleaseContext,
    artifact_npm,
    commit_status,
    find_tag,
    is_patch_bump,
)
from repo_risk.supply_chain.releases.constants import BURST_SIZE, LIFECYCLE, NPM_RECENT, SECONDS_PER_DAY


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
