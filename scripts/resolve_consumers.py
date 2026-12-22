"""Deep mode, resolve tier: consumer trees of the project's own published packages.

What an end user gets when installing the latest release: npm installs with --ignore-scripts and
checks registry signatures, PyPI compiles name==version, downloads binary wheels only and verifies
PEP 740 attestations offline, crates.io generates a lockfile and fetches the crate sources. The
downloaded files stay on disk as data for the analyze tier; nothing in them is executed.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import lockfiles
from common import Status, download, http_request, safe_call
from sandbox import CONTAINER_DIR

if TYPE_CHECKING:
    from resolve import Resolver

NPM_REGISTRY = "--registry=https://registry.npmjs.org/"
NPM_CONSUMER_COMMAND = (
    f"npm install --ignore-scripts --no-bin-links --no-audit --no-fund --omit=dev {NPM_REGISTRY} "
    f"--cache /tmp/npm-cache --userconfig /dev/null 1>&2 && npm audit signatures --json {NPM_REGISTRY} "
    "--cache /tmp/npm-cache --userconfig /dev/null; true"
)
PY_CONSUMER_COMMAND = (
    "uv pip compile --no-config --no-build --index-url https://pypi.org/simple "
    "--cache-dir /tmp/uv -o /w/resolved.txt req.in 1>&2 && "
    "python -m pip download --only-binary=:all: --no-deps --no-cache-dir -q "
    "--index-url https://pypi.org/simple -d /tmp/wheels -r /w/resolved.txt 1>&2 && cp /tmp/wheels/* /w/wheels/"
)
WHEEL_META_COMMAND = (
    "python -I /inner/wheel_meta.py /w/wheels /tmp/site && "
    "mkdir -p /w/site-packages && cp -r /tmp/site/. /w/site-packages/"
)
SAFE_FILENAME = re.compile(r"[A-Za-z0-9._+-]+")


def _labelled_work(resolver: Resolver, package: dict, kind: str) -> tuple[str, str, str, Path] | None:
    name, version = package["name"], package.get("latest_version")
    if not version:
        return None
    label = resolver.label(f"{name}-{version}")
    return name, version, label, resolver.fresh_work(kind, label)


# ------------------------------------------------------------ npm


def npm_consumer(resolver: Resolver, package: dict) -> None:
    """Install the published npm package without scripts and verify its registry signatures."""
    labelled = _labelled_work(resolver, package, "npm-consumer")
    if not labelled:
        return
    name, version, label, work = labelled
    manifest = {"name": "repo-risk-consumer", "version": "0.0.0", "private": True, "dependencies": {name: version}}
    (work / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    with resolver.sandbox.egress(["npm", "sigstore"], f"npmc-{label}") as egress_log:  # sigstore: provenance checks
        record = resolver.sandbox.run_tool(
            f"npm-consumer-{label}",
            "node",
            ["sh", "-c", NPM_CONSUMER_COMMAND],
            mounts=[(work, "/w", "rw")],
            network="egress",
            workdir="/w",
            timeout=resolver.timeout,
        )
    item = resolver.lock_item(
        record,
        egress_log,
        kind="consumer_tree",
        ecosystem="npm",
        package=f"{name}@{version}",
        files_dir=resolver.relative(work),
    )
    lock = work / "package-lock.json"
    if lock.is_file():
        rel = f"resolved/npm-consumer/{label}/package-lock.json"
        lockfiles.parse_package_lock(resolver.inventory, rel, resolver.keep(lock, rel))
        item["lockfile"] = rel
    try:
        signatures = json.loads((resolver.run.root / record["output"]).read_text(encoding="utf-8") or "null")
    except ValueError:
        signatures = {"raw": resolver.record_output(record, 20000)}
    item["audit_signatures"] = summarise_npm_signatures(signatures)
    if item.get("lockfile"):
        lock_text = (resolver.run.root / item["lockfile"]).read_text(encoding="utf-8", errors="replace")
        packages = json.loads(lock_text).get("packages") or {}
        item["audit_signatures"]["packages_checked"] = sum(1 for key in packages if key)


def summarise_npm_signatures(signatures: Any) -> dict:
    """The invalid and missing signatures `npm audit signatures --json` reported."""
    if not isinstance(signatures, dict):
        return {"status": "unavailable", "raw": str(signatures)[:500]}
    if signatures.get("error"):
        return {"status": Status.ERROR, "error": json.dumps(signatures["error"])[:600]}
    invalid = signatures.get("invalid") or []
    missing = signatures.get("missing") or []
    return {
        "status": Status.OK,
        "invalid_signatures": [
            {"name": entry.get("name"), "version": entry.get("version"), "code": entry.get("code")} for entry in invalid
        ][:200],
        "missing_signatures": [{"name": entry.get("name"), "version": entry.get("version")} for entry in missing][:200],
        "note": "npm audit signatures verifies each installed package's registry signature and, where present, its "
        "provenance attestation; packages not listed as invalid or missing verified.",
    }


# ------------------------------------------------------------ PyPI


def py_consumer(resolver: Resolver, package: dict) -> None:
    """Resolve the published PyPI package, download its wheels as data and verify its attestations."""
    labelled = _labelled_work(resolver, package, "py-consumer")
    if not labelled:
        return
    name, version, label, work = labelled
    (work / "wheels").mkdir()
    (work / "req.in").write_text(f"{name}=={version}\n", encoding="utf-8")
    with resolver.sandbox.egress(["pypi"], f"pyc-{label}") as egress_log:
        record = resolver.sandbox.run_tool(
            f"py-consumer-{label}",
            "uv",
            ["sh", "-c", PY_CONSUMER_COMMAND],
            mounts=[(work, "/w", "rw")],
            network="egress",
            workdir="/w",
            timeout=resolver.timeout,
        )
    item = resolver.lock_item(
        record,
        egress_log,
        kind="consumer_tree",
        ecosystem="PyPI",
        package=f"{name}=={version}",
        files_dir=resolver.relative(work),
    )
    resolved = work / "resolved.txt"
    if resolved.is_file():
        rel = f"resolved/pypi-consumer/{label}/requirements.resolved.txt"
        lockfiles.parse_requirements(resolver.inventory, rel, resolver.keep(resolved, rel))
        item["lockfile"] = rel
    item["wheels_downloaded"] = len(list((work / "wheels").iterdir()))
    if item["wheels_downloaded"]:
        item["dist_info"] = wheel_metadata(resolver, work, label)
    item["attestations"] = py_attestations(resolver, name, version, label)


def wheel_metadata(resolver: Resolver, work: Path, label: str) -> dict:
    """Unpack only *.dist-info/ from the downloaded wheels (offline sandbox) so Syft can catalog
    the consumer tree like an installed site-packages; no package code is extracted."""
    record = resolver.sandbox.run_tool(
        f"wheel-meta-{label}",
        "tools",
        ["sh", "-c", WHEEL_META_COMMAND],
        mounts=[(work, "/w", "rw"), (CONTAINER_DIR / "inner", "/inner", "ro")],
        workdir="/tmp",
        timeout=600,
    )
    try:
        out = json.loads(resolver.record_output(record).strip().splitlines()[-1])
    except (ValueError, IndexError, KeyError, TypeError, AttributeError):
        out = {}
    return {"status": record["status"], **out}


def _fetch_attestation_files(resolver: Resolver, name: str, version: str, entries: list, work: Path) -> dict:
    status: dict = {}
    cap = int(resolver.config["acquire"]["max_artifact_mb"]) << 20
    release = f"{urllib.parse.quote(name)}/{urllib.parse.quote(version)}"
    for entry in entries:
        filename = entry["filename"]
        provenance = safe_call(
            http_request, f"https://pypi.org/integrity/{release}/{filename}/provenance", timeout=60, default=None
        )
        if not provenance:
            status[filename] = "no attestation published"
            continue
        (work / f"{filename}.provenance").write_text(json.dumps(provenance), encoding="utf-8")
        if safe_call(download, entry["url"], work / filename, cap, default=None) is None:
            status[filename] = "download failed"
    return status


def py_attestations(resolver: Resolver, name: str, version: str, label: str) -> dict:
    """Cryptographically verify PEP 740 attestations of each release file against the repo."""
    target = resolver.run.target
    repo_url = f"https://github.com/{target['owner']}/{target['repo']}"
    meta = http_request(
        f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json", timeout=60
    )
    entries = [entry for entry in (meta.get("urls") or []) if SAFE_FILENAME.fullmatch(entry.get("filename", ""))]
    entries = entries[: int(resolver.deep.get("max_attestation_files", 8))]
    if not entries:
        return {"repository": repo_url, "files": {}, "note": "no release files listed"}
    # pypi-attestations does not honour proxy settings, so the host fetches each file and its
    # provenance as plain data and the container verifies them offline (bundled Sigstore root).
    work = resolver.fresh_work("py-attest", label)
    status = _fetch_attestation_files(resolver, name, version, entries, work)
    todo = [entry["filename"] for entry in entries if entry["filename"] not in status]
    text = ""
    if todo:
        loop = " ".join(
            f"pypi-attestations verify pypi --offline --repository {repo_url} "
            f"--provenance-file '/att/{filename}.provenance' '/att/{filename}' 2>&1; echo \"EXIT[{filename}]=$?\";"
            for filename in todo
        )
        record = resolver.sandbox.run_tool(
            f"pypi-attestations-{label}", "tools", ["sh", "-c", loop], mounts=[(work, "/att", "ro")], timeout=900
        )
        text = resolver.record_output(record, 200000)
        for filename, code in re.findall(r"EXIT\[([A-Za-z0-9._+-]+)\]=(\d+)", text):
            status[filename] = "verified" if code == "0" else "FAILED verification"
    return {
        "repository": repo_url,
        "files": status,
        "all_verified": bool(status) and all(outcome == "verified" for outcome in status.values()),
        "output_tail": text[-2000:],
        "note": "Each file's PEP 740 attestation is verified offline with Sigstore and must name this repository "
        "as its publisher. 'FAILED verification' with a published attestation is serious: read output_tail.",
    }


# ------------------------------------------------------------ crates.io


def cargo_consumer(resolver: Resolver, package: dict) -> None:
    """Generate a lockfile for the published crate and fetch the crate sources as data."""
    labelled = _labelled_work(resolver, package, "cargo-consumer")
    if not labelled:
        return
    name, version, label, work = labelled
    (work / "src").mkdir()
    (work / "src" / "lib.rs").touch()
    (work / "Cargo.toml").write_text(
        f'[package]\nname = "repo-risk-consumer"\nversion = "0.0.0"\nedition = "2021"\n\n'
        f'[dependencies]\n{json.dumps(name)} = "={version}"\n',
        encoding="utf-8",
    )
    resolver.cargo(work, label, "consumer_tree", package=f"{name}@{version}", fetch=True)
