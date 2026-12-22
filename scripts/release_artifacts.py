"""Release artifacts and their links to git, for releases.py.

Tags and commits are read from the bare history clone; each published artifact is downloaded
with a size cap, extracted as data only, and compared file-by-file with the git tree it claims to
come from, using git blob ids (no blobs need to be fetched).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from common import Run, download, git, git_blob_sha1, has_history, long_path, safe_call, walk_files
from extract import safe_extract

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


@dataclass
class ReleaseContext:
    """What every registry analysis needs: the run, its tags, the config and the error list."""

    run: Run
    tags: dict
    config: dict
    errors: list = field(default_factory=list)

    @property
    def max_artifact_bytes(self) -> int:
        """The size cap for one downloaded artifact."""
        return int(self.config["acquire"]["max_artifact_mb"]) << 20


def semver_tuple(version: str) -> tuple[int, ...] | None:
    """(major, minor, patch) of a version string, or None when it is not semver-like."""
    match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", version or "")
    return tuple(int(part) for part in match.groups()) if match else None


def is_patch_bump(previous: str, current: str) -> bool:
    """Whether current is a patch release after previous."""
    old, new = semver_tuple(previous), semver_tuple(current)
    return bool(old and new and old[:2] == new[:2] and new[2] > old[2])


def find_tag(tags: dict, name: str, version: str) -> str | None:
    """The git tag that names this package version, trying the common naming schemes."""
    short = name.rsplit("/", maxsplit=1)[-1]
    for candidate in (
        f"v{version}",
        version,
        f"{name}@{version}",
        f"{short}@{version}",
        f"{short}-v{version}",
        f"{short}-{version}",
        f"release-{version}",
        f"{name}-v{version}",
    ):
        if candidate in tags:
            return candidate
    return None


def all_tags(run: Run) -> dict:
    """Tag name -> commit it points at (annotated tags peeled)."""
    if not has_history(run):
        return {}
    tag_lines = git(run, "for-each-ref", "--format=%(refname:short)\x1f%(objectname)\x1f%(*objectname)", "refs/tags")
    tags = {}
    for line in tag_lines.splitlines():
        parts = line.split("\x1f")
        if len(parts) == TAG_FIELDS:
            tags[parts[0]] = parts[2] or parts[1]
    return tags


def commit_status(run: Run, sha: str | None) -> dict:
    """Whether a commit exists in the history clone and which branches contain it."""
    if not sha or not has_history(run):
        return {"commit": sha, "exists": None, "on_branches": None}
    exists = git(run, "cat-file", "-t", sha, check=False).strip() == "commit"
    branches = (
        git(run, "for-each-ref", f"--contains={sha}", "--format=%(refname:short)", "refs/heads", check=False).split()
        if exists
        else []
    )
    return {"commit": sha, "exists": exists, "on_branches": branches[:5]}


def tree_blobs(run: Run, commit: str, subdir: str) -> dict:
    """Path (relative to subdir) -> blob id of every file in the commit's tree under subdir."""
    args = ["ls-tree", "-r", "--full-tree", commit]
    if subdir:
        args += ["--", subdir.rstrip("/") + "/"]
    tree_listing = git(run, *args, timeout=300)
    blobs = {}
    for line in tree_listing.splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == TAG_FIELDS and parts[1] == "blob":
            rel = path[len(subdir.rstrip("/")) + 1 :] if subdir else path
            blobs[rel] = parts[2]
    return blobs


def _stem(path: str) -> str:
    return re.sub(r"\.[^./]+$", "", PurePosixPath(path).name).lower()


def compare_artifact(run: Run, artifact_dir: Path, commit: str, subdir: str) -> dict:
    """Compare an extracted artifact file-by-file with the commit's tree."""
    repo = tree_blobs(run, commit, subdir)
    repo_stems = {_stem(path) for path in repo}
    same, modified, crlf_only, only_in_artifact = [], [], [], []
    for rel in walk_files(artifact_dir, skip_dirs=set()):
        content = Path(long_path(artifact_dir / rel)).read_bytes()
        if rel not in repo:
            only_in_artifact.append(rel)
        elif repo[rel] == git_blob_sha1(content):
            same.append(rel)
        elif git_blob_sha1(content.replace(b"\r\n", b"\n")) == repo[rel]:
            crlf_only.append(rel)
        else:
            modified.append(rel)
    unexpected = [
        {"path": path, "has_same_named_source_in_repo": _stem(path) in repo_stems}
        for path in only_in_artifact
        if CODE_EXT.search(path) and not EXPECTED_BUILD.search(path)
    ]
    modified_code = [path for path in modified if CODE_EXT.search(path) and not path.endswith(("package.json",))]
    return {
        "compared_commit": commit,
        "subdir": subdir or "/",
        "artifact_files": len(same) + len(modified) + len(crlf_only) + len(only_in_artifact),
        "repo_files": len(repo),
        "identical": len(same),
        "line_endings_only": len(crlf_only),
        "modified": modified[:200],
        "modified_code_files": modified_code[:200],
        "only_in_artifact": only_in_artifact[:300],
        "unexpected_code_only_in_artifact": unexpected[:200],
        "pth_files": [path for path in only_in_artifact + modified if path.endswith(".pth")],
        "artifact_dir": artifact_dir.relative_to(run.root).as_posix(),
    }


def pkg_subdir(run: Run, ecosystem: str, name: str) -> str:
    """The directory of the package's manifest in the repository ("" for the root)."""
    for candidate in (run.read("dependencies.json", {}) or {}).get("own_package_candidates", []):
        if candidate["ecosystem"] == ecosystem and candidate["name"] == name:
            parent = PurePosixPath(candidate["manifest"]).parent.as_posix()
            return "" if parent == "." else parent
    return ""


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", text)


def artifact_npm(context: ReleaseContext, name: str, version: str, meta: dict) -> dict | None:
    """Download the npm tarball of a version and compare it with its gitHead or tag."""
    run = context.run
    tarball = (meta.get("dist") or {}).get("tarball")
    if not tarball:
        return None
    dest = run.artifacts / "npm" / _safe_name(f"{name}-{version}")
    archive = run.tmp_dir / "npm.tgz"
    download(tarball, archive, context.max_artifact_bytes)
    extracted = safe_extract(archive, dest, strip_components=1)
    archive.unlink()
    git_head = meta.get("gitHead")
    commit = git_head if commit_status(run, git_head).get("exists") else None
    tag = find_tag(context.tags, name, version)
    commit = commit or (context.tags.get(tag) if tag else None)
    if not commit:
        return {
            "extracted": extracted,
            "artifact_dir": dest.relative_to(run.root).as_posix(),
            "note": "no gitHead or tag links this version to a commit; compare skipped",
        }
    basis = "gitHead" if git_head and commit == git_head else ("tag " + tag if tag else None)
    comparison = safe_call(
        compare_artifact,
        run,
        dest,
        commit,
        pkg_subdir(run, "npm", name),
        errors=context.errors,
        label="npm artifact compare",
    )
    if comparison:
        comparison["basis"] = basis
        try:
            published = json.loads((dest / "package.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return comparison
        scripts = published.get("scripts") or {}
        comparison["published_lifecycle_scripts"] = {key: scripts[key] for key in LIFECYCLE if key in scripts}
    return comparison


def artifact_pypi(context: ReleaseContext, name: str, version: str, files: list) -> dict:
    """Download the sdist and pure-Python wheel of a version and compare them with its tag."""
    run = context.run
    comparisons = {}
    tag = find_tag(context.tags, name, version)
    commit = context.tags.get(tag) if tag else None
    subdir = pkg_subdir(run, "PyPI", name)
    sdist = next((entry for entry in files if entry.get("packagetype") == "sdist"), None)
    wheel = next(
        (
            entry
            for entry in files
            if entry.get("packagetype") == "bdist_wheel" and entry["filename"].endswith("-none-any.whl")
        ),
        None,
    )
    for kind, entry, strip in (("sdist", sdist, 1), ("wheel", wheel, 0)):
        if not entry:
            continue
        dest = run.artifacts / "pypi" / _safe_name(entry["filename"])
        archive = run.tmp_dir / entry["filename"]
        safe_call(
            download, entry["url"], archive, context.max_artifact_bytes, errors=context.errors, label=f"pypi {kind}"
        )
        if not archive.is_file():
            continue
        extracted = safe_extract(archive, dest, strip_components=strip)
        archive.unlink()
        if not commit:
            comparisons[kind] = {
                "extracted": extracted,
                "artifact_dir": dest.relative_to(run.root).as_posix(),
                "note": "no tag matches this version; compare skipped",
            }
            continue
        compared_dir = subdir
        if kind == "wheel" and (run.src / subdir / "src").is_dir():
            # wheels contain the import packages; compare them against src/ layout or the package root
            compared_dir = f"{subdir}/src".strip("/")
        comparison = safe_call(
            compare_artifact, run, dest, commit, compared_dir, errors=context.errors, label=f"pypi {kind} compare"
        )
        if comparison:
            comparison["basis"] = f"tag {tag}"
            comparisons[kind] = comparison
    return comparisons


def _vcs_signals(latest: str, vcs: dict, status: dict) -> list:
    sha = (vcs.get("git") or {}).get("sha1")
    signals = []
    if sha and status["exists"] is False:
        signals.append(
            {
                "type": "vcs_commit_missing",
                "version": latest,
                "detail": f".cargo_vcs_info.json commit {sha[:12]} not in repo",
            }
        )
    elif sha and status["exists"] and not status["on_branches"]:
        signals.append(
            {"type": "vcs_commit_not_on_branch", "version": latest, "detail": f"commit {sha[:12]} is on no branch"}
        )
    if (vcs.get("git") or {}).get("dirty"):
        signals.append(
            {
                "type": "published_from_dirty_tree",
                "version": latest,
                "detail": "crate was packaged from a dirty working tree",
            }
        )
    return signals


def artifact_crate(context: ReleaseContext, name: str, latest: str) -> tuple[dict | None, list]:
    """Download the latest .crate, check its recorded VCS commit and compare it with the tree.

    Returns the comparison (or None) and the signals found."""
    run = context.run
    dest = run.artifacts / "crates" / f"{name}-{latest}"
    archive = run.tmp_dir / f"{name}-{latest}.crate"
    url = f"https://static.crates.io/crates/{name}/{name}-{latest}.crate"
    if not safe_call(download, url, archive, context.max_artifact_bytes, errors=context.errors, label="crate download"):
        return None, []
    safe_extract(archive, dest, strip_components=1)
    archive.unlink()
    try:
        vcs = json.loads((dest / ".cargo_vcs_info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        vcs = {}
    sha = (vcs.get("git") or {}).get("sha1")
    status = commit_status(run, sha)
    signals = _vcs_signals(latest, vcs, status)
    commit = sha if status.get("exists") else context.tags.get(find_tag(context.tags, name, latest) or "")
    if not commit:
        return None, signals
    comparison = safe_call(
        compare_artifact,
        run,
        dest,
        commit,
        vcs.get("path_in_vcs") or pkg_subdir(run, "crates.io", name),
        errors=context.errors,
        label="crate compare",
    )
    if not comparison:
        return None, signals
    comparison["basis"] = "cargo_vcs_info" if sha and status.get("exists") else "tag"
    if comparison.get("unexpected_code_only_in_artifact"):
        signals.append(
            {
                "type": "artifact_code_not_in_tree",
                "version": latest,
                "hard_gate_candidate": True,
                "detail": f"{len(comparison['unexpected_code_only_in_artifact'])} code files in the .crate are not "
                "in the git tree",
            }
        )
    return comparison, signals
