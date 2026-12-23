"""PyPI: provenance, yanks and tag links across recent releases, and the latest artifacts."""

from __future__ import annotations

import urllib.parse

from repo_risk.core import http_request, safe_call
from repo_risk.supply_chain.releases.artifacts import ReleaseContext, artifact_pypi, find_tag
from repo_risk.supply_chain.releases.constants import PYPI_RECENT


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
