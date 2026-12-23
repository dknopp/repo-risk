"""Where license facts come from: deps.dev, the license files in the tree and the published packages."""

from __future__ import annotations

import re
import urllib.parse
from pathlib import Path

from repo_risk.core import Run, http_request, read_text, safe_call, walk_files
from repo_risk.licenses.constants import (
    DEPSDEV_BATCH,
    DEPSDEV_BATCH_URL,
    DEPSDEV_VERSION_URL,
    FILE_SIGNS,
    LICENSE_FILE,
    LICENSE_FILE_DEPTH,
    LICENSE_READ_LIMIT,
    MAX_DETECTED,
    OSV_TO_SYS,
)


def _version_key(dep: dict) -> dict:
    return {"system": OSV_TO_SYS[dep["ecosystem"]], "name": dep["name"], "version": dep["version"]}


def depsdev_licenses(deps: list[dict], cap: int, errors: list) -> dict:
    """SPDX licenses per (system, name, version), from deps.dev's batch API or one lookup each."""
    licenses_by_version: dict = {}
    todo = [dep for dep in deps if dep["ecosystem"] in OSV_TO_SYS][:cap]
    requests = [{"versionKey": _version_key(dep)} for dep in todo]
    batch_ok = False
    for start in range(0, len(requests), DEPSDEV_BATCH):
        response = safe_call(
            http_request,
            DEPSDEV_BATCH_URL,
            method="POST",
            json_body={"requests": requests[start : start + DEPSDEV_BATCH]},
            timeout=180,
            errors=errors,
            label="deps.dev versionbatch",
        )
        if not response:
            break
        batch_ok = True
        for entry in response.get("responses") or []:
            key = (entry.get("request") or {}).get("versionKey") or {}
            licenses = (entry.get("version") or {}).get("licenses") or []
            licenses_by_version[(key.get("system"), key.get("name"), key.get("version"))] = licenses
    if not batch_ok:
        for dep in todo:
            system = OSV_TO_SYS[dep["ecosystem"]]
            version = safe_call(
                http_request,
                DEPSDEV_VERSION_URL.format(
                    system=system,
                    name=urllib.parse.quote(dep["name"], safe=""),
                    version=urllib.parse.quote(dep["version"], safe=""),
                ),
                errors=None,
                label="deps.dev version",
            )
            licenses_by_version[(system, dep["name"], dep["version"])] = (version or {}).get("licenses") or []
    return licenses_by_version


def license_files(src: Path) -> list:
    """License-like files near the root of the tree, with the licenses their text mentions."""
    files = []
    if src.is_dir():
        for rel in walk_files(src):
            if LICENSE_FILE.search(rel) and rel.count("/") <= LICENSE_FILE_DEPTH:
                text = read_text(src / rel, LICENSE_READ_LIMIT)
                detected = [license_id for pattern, license_id in FILE_SIGNS if re.search(pattern, text, re.I)]
                files.append({"path": rel, "detected": detected[:MAX_DETECTED], "top_level": "/" not in rel})
    return files


def manifest_licenses(run: Run) -> list[dict]:
    """The licenses the project's own published packages declare."""
    published = []
    for package in (run.read("packages.json", {}) or {}).get("own_packages", []):
        licenses = (package.get("latest") or {}).get("licenses")
        if licenses:
            published.append({"package": package["name"], "ecosystem": package["ecosystem"], "licenses": licenses})
    return published
