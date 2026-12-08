"""Checkpoint D data (native engine): registry and release-artifact forensics.

For each package this repo publishes (npm, PyPI, crates.io):
- publisher identity per version and changes over time
- provenance/attestations present in earlier versions but missing later
- install scripts or new dependencies introduced in a patch release
- versions with no matching tag, gitHead/VCS commit missing or on no branch
- unpublished/yanked versions and release bursts
- the latest published artifact compared file-by-file with the git tree it claims
  to come from, using git blob ids (no blobs need to be fetched)

Artifacts are downloaded with a size cap and extracted as data only.

Usage: python -I releases.py <run_dir>
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, download, git, git_blob_sha1, has_history, http_request, load_config, log, main_guard,  # noqa: E402
                    own_packages, parse_time, run_from_argv, safe_call, safe_extract, walk_files, _long)

CODE_EXT = re.compile(r"\.(js|cjs|mjs|jsx|ts|tsx|py|pyw|pth|sh|bash|ps1|bat|cmd|rb|php|pl|lua|go|rs|c|cc|cpp|h|java|kt|cs|node|so|dll|dylib|exe|wasm|pyc)$", re.I)
EXPECTED_BUILD = re.compile(r"(^|/)(dist|build|lib|cjs|esm|es|umd|out|types|typings|\.next|target|_build|bundles?)/|\.min\.(js|css)$|\.d\.ts$|\.map$|"
                            r"(^|/)(PKG-INFO|setup\.cfg|\.cargo_vcs_info\.json|Cargo\.toml\.orig|Cargo\.lock|RECORD|WHEEL|METADATA|entry_points\.txt|"
                            r"top_level\.txt|INSTALLER|REQUESTED|direct_url\.json)$|\.egg-info/|\.dist-info/", re.I)
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")


def semver_tuple(v: str):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


def is_patch_bump(prev: str, cur: str) -> bool:
    a, b = semver_tuple(prev), semver_tuple(cur)
    return bool(a and b and a[:2] == b[:2] and b[2] > a[2])


def find_tag(tags: dict, name: str, ver: str) -> str | None:
    short = name.split("/")[-1]
    for cand in (f"v{ver}", ver, f"{name}@{ver}", f"{short}@{ver}", f"{short}-v{ver}", f"{short}-{ver}", f"release-{ver}", f"{name}-v{ver}"):
        if cand in tags:
            return cand
    return None


def all_tags(run: Run) -> dict:
    if not has_history(run):
        return {}
    out = git(run, "for-each-ref", "--format=%(refname:short)\x1f%(objectname)\x1f%(*objectname)", "refs/tags")
    tags = {}
    for ln in out.splitlines():
        p = ln.split("\x1f")
        if len(p) == 3:
            tags[p[0]] = p[2] or p[1]
    return tags


def commit_status(run: Run, sha: str | None) -> dict:
    if not sha or not has_history(run):
        return {"commit": sha, "exists": None, "on_branches": None}
    exists = git(run, "cat-file", "-t", sha, check=False).strip() == "commit"
    branches = git(run, "for-each-ref", f"--contains={sha}", "--format=%(refname:short)", "refs/heads", check=False).split() if exists else []
    return {"commit": sha, "exists": exists, "on_branches": branches[:5]}


def tree_blobs(run: Run, commit: str, subdir: str) -> dict:
    args = ["ls-tree", "-r", "--full-tree", commit]
    if subdir:
        args += ["--", subdir.rstrip("/") + "/"]
    out = git(run, *args, timeout=300)
    blobs = {}
    for ln in out.splitlines():
        meta, _, path = ln.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            rel = path[len(subdir.rstrip("/")) + 1:] if subdir else path
            blobs[rel] = parts[2]
    return blobs


def compare_artifact(run: Run, art_dir: str, commit: str, subdir: str) -> dict:
    repo = tree_blobs(run, commit, subdir)
    repo_stems = {re.sub(r"\.[^./]+$", "", os.path.basename(p)).lower() for p in repo}
    same, modified, crlf_only, only_art = [], [], [], []
    for rel in walk_files(art_dir, skip_dirs=set()):
        with open(_long(os.path.join(art_dir, rel)), "rb") as f:
            data = f.read()
        bid = git_blob_sha1(data)
        if rel in repo:
            if repo[rel] == bid:
                same.append(rel)
            elif git_blob_sha1(data.replace(b"\r\n", b"\n")) == repo[rel]:
                crlf_only.append(rel)
            else:
                modified.append(rel)
        else:
            only_art.append(rel)
    def unexpected(paths):
        out = []
        for p in paths:
            if not CODE_EXT.search(p) or EXPECTED_BUILD.search(p):
                continue
            stem = re.sub(r"\.[^./]+$", "", os.path.basename(p)).lower()
            out.append({"path": p, "has_same_named_source_in_repo": stem in repo_stems})
        return out
    mod_code = [p for p in modified if CODE_EXT.search(p) and not p.endswith(("package.json",))]
    return {
        "compared_commit": commit, "subdir": subdir or "/",
        "artifact_files": len(same) + len(modified) + len(crlf_only) + len(only_art), "repo_files": len(repo),
        "identical": len(same), "line_endings_only": len(crlf_only),
        "modified": modified[:200], "modified_code_files": mod_code[:200],
        "only_in_artifact": only_art[:300],
        "unexpected_code_only_in_artifact": unexpected(only_art)[:200],
        "pth_files": [p for p in only_art + modified if p.endswith(".pth")],
        "artifact_dir": os.path.relpath(art_dir, run.root).replace(os.sep, "/"),
    }


def pkg_subdir(run: Run, eco: str, name: str) -> str:
    for o in (run.read("dependencies.json", {}) or {}).get("own_package_candidates", []):
        if o["ecosystem"] == eco and o["name"] == name:
            d = os.path.dirname(o["manifest"])
            return d
    return ""


# ------------------------------------------------------------------ npm

def analyze_npm(run: Run, p: dict, tags: dict, cfg: dict, errors: list) -> dict:
    name = p["name"]
    url_name = urllib.parse.quote(name, safe="@")
    doc = http_request(f"https://registry.npmjs.org/{url_name.replace('/', '%2F')}", timeout=180, max_bytes=120 << 20)
    times = doc.get("time") or {}
    versions = doc.get("versions") or {}
    ordered = sorted([v for v in versions if v in times], key=lambda v: times[v])
    unpublished = [v for v in times if v not in ("created", "modified") and v not in versions]
    recent = ordered[-30:]
    rows, signals = [], []
    publishers_seen: Counter = Counter()
    for v in ordered[:-30]:
        publishers_seen[(versions[v].get("_npmUser") or {}).get("name")] += 1
    prev = None
    had_provenance = any((versions[v].get("dist") or {}).get("attestations") for v in ordered[:-1])
    for v in recent:
        m = versions[v]
        pub = (m.get("_npmUser") or {}).get("name")
        scripts = {k: (m.get("scripts") or {}).get(k) for k in LIFECYCLE if (m.get("scripts") or {}).get(k)}
        att = (m.get("dist") or {}).get("attestations")
        deps = set((m.get("dependencies") or {}).keys())
        row = {"version": v, "published": times.get(v), "publisher": pub, "install_scripts": scripts or None,
               "provenance": bool(att), "git_head": m.get("gitHead"), "tag": find_tag(tags, name, v),
               "deprecated": m.get("deprecated")}
        if publishers_seen and pub not in publishers_seen:
            signals.append({"type": "new_publisher", "version": v, "detail": f"published by '{pub}', who had not published earlier versions"})
        if prev:
            pm = versions[prev]
            pscripts = {k for k in LIFECYCLE if (pm.get("scripts") or {}).get(k)}
            added = set(scripts) - pscripts
            if added:
                signals.append({"type": "install_script_added", "version": v, "patch_release": is_patch_bump(prev, v),
                                "hard_gate_candidate": is_patch_bump(prev, v),
                                "detail": f"lifecycle scripts added vs {prev}: {sorted(added)} = {[scripts[k] for k in added]}"})
            pdeps = set((pm.get("dependencies") or {}).keys())
            if is_patch_bump(prev, v) and deps - pdeps:
                signals.append({"type": "dependency_added_in_patch", "version": v, "detail": f"new dependencies vs {prev}: {sorted(deps - pdeps)[:20]}"})
            if (pm.get("dist") or {}).get("attestations") and not att:
                signals.append({"type": "provenance_lost", "version": v, "detail": f"{prev} had npm provenance, {v} does not"})
        publishers_seen[pub] += 1
        if not row["tag"] and not row["git_head"]:
            signals.append({"type": "no_matching_tag_or_githead", "version": v, "detail": "no git tag or gitHead links this version to the repo"})
        if row["git_head"]:
            cs = commit_status(run, row["git_head"])
            row["git_head_status"] = cs
            if cs["exists"] is False:
                signals.append({"type": "githead_missing", "version": v, "detail": f"gitHead {row['git_head'][:12]} does not exist in the repository"})
            elif cs["exists"] and not cs["on_branches"]:
                signals.append({"type": "githead_not_on_branch", "version": v, "detail": f"gitHead {row['git_head'][:12]} is on no branch"})
        rows.append(row)
        prev = v
    stamps = sorted(parse_time(times[v]) for v in recent if parse_time(times.get(v)))
    for i in range(len(stamps)):
        j = i
        while j + 1 < len(stamps) and (stamps[j + 1] - stamps[i]).total_seconds() < 86400:
            j += 1
        if j - i + 1 >= 5:
            signals.append({"type": "release_burst", "detail": f"{j - i + 1} versions within 24h starting {stamps[i].isoformat()}"})
            break
    if unpublished:
        signals.append({"type": "unpublished_versions", "detail": f"versions present in history but unpublished: {unpublished[-15:]}"})
    latest = (doc.get("dist-tags") or {}).get("latest") or (ordered[-1] if ordered else None)
    res = {"ecosystem": "npm", "name": name, "latest": latest, "version_count": len(ordered),
           "maintainers": [m.get("name") for m in doc.get("maintainers") or []][:30],
           "had_provenance_before_latest": had_provenance, "versions": rows, "signals": signals}
    if latest:
        res["artifact"] = artifact_npm(run, name, latest, versions[latest], tags, cfg, errors)
        if res["artifact"] and res["artifact"].get("unexpected_code_only_in_artifact"):
            res["signals"].append({"type": "artifact_code_not_in_tree", "version": latest, "hard_gate_candidate": True,
                                   "detail": f"{len(res['artifact']['unexpected_code_only_in_artifact'])} code files in the published tarball are not in the git tree"})
    return res


def artifact_npm(run: Run, name: str, ver: str, meta: dict, tags: dict, cfg: dict, errors: list) -> dict | None:
    tarball = (meta.get("dist") or {}).get("tarball")
    if not tarball:
        return None
    dest = os.path.join(run.artifacts, "npm", re.sub(r"[^A-Za-z0-9_.\-]", "_", f"{name}-{ver}"))
    tgz = os.path.join(run.tmp, "npm.tgz")
    download(tarball, tgz, int(cfg["acquire"]["max_artifact_mb"]) << 20)
    rep = safe_extract(tgz, dest, strip_components=1)
    os.remove(tgz)
    commit = meta.get("gitHead") if commit_status(run, meta.get("gitHead")).get("exists") else None
    tag = find_tag(tags, name, ver)
    commit = commit or (tags.get(tag) if tag else None)
    basis = "gitHead" if meta.get("gitHead") and commit == meta.get("gitHead") else ("tag " + tag if tag and commit else None)
    if not commit:
        return {"extracted": rep, "artifact_dir": os.path.relpath(dest, run.root).replace(os.sep, "/"),
                "note": "no gitHead or tag links this version to a commit; compare skipped"}
    cmp = safe_call(compare_artifact, run, dest, commit, pkg_subdir(run, "npm", name), errors=errors, label="npm artifact compare")
    if cmp:
        cmp["basis"] = basis
        try:
            with open(os.path.join(dest, "package.json"), encoding="utf-8") as f:
                pj = json.load(f)
            cmp["published_lifecycle_scripts"] = {k: pj["scripts"][k] for k in LIFECYCLE if k in (pj.get("scripts") or {})}
        except (OSError, ValueError):
            pass
    return cmp


# ------------------------------------------------------------------ PyPI

def analyze_pypi(run: Run, p: dict, tags: dict, cfg: dict, errors: list) -> dict:
    name = p["name"]
    doc = http_request(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json", timeout=120, max_bytes=80 << 20)
    rels = doc.get("releases") or {}
    def first_upload(v):
        ts = [f.get("upload_time_iso_8601") for f in rels[v] if f.get("upload_time_iso_8601")]
        return min(ts) if ts else None
    ordered = sorted([v for v in rels if rels[v] and first_upload(v)], key=first_upload)
    recent = ordered[-20:]
    rows, signals = [], []
    prev_prov = None
    for v in recent:
        files = rels[v]
        prov = None
        for f in files[:1]:
            r = safe_call(http_request, f"https://pypi.org/integrity/{urllib.parse.quote(name)}/{urllib.parse.quote(v)}/"
                          f"{urllib.parse.quote(f['filename'])}/provenance", headers={"Accept": "application/vnd.pypi.integrity.v1+json"},
                          errors=None, label="pypi provenance")
            if r:
                pubs = [b.get("publisher") or {} for b in r.get("attestation_bundles") or []]
                prov = [{"kind": x.get("kind"), "repository": x.get("repository"), "workflow": x.get("workflow"),
                         "environment": x.get("environment")} for x in pubs]
        row = {"version": v, "uploaded": first_upload(v), "files": [f["filename"] for f in files][:8],
               "yanked": any(f.get("yanked") for f in files), "yanked_reason": next((f.get("yanked_reason") for f in files if f.get("yanked")), None),
               "provenance": prov, "tag": find_tag(tags, name, v)}
        if prov:
            repos = {x.get("repository") for x in prov if x.get("repository")}
            if repos and run.target["full_name"].lower() not in {r.lower() for r in repos}:
                signals.append({"type": "provenance_from_other_repo", "version": v, "detail": f"attested publisher repository {sorted(repos)}"})
        if prev_prov and not prov:
            signals.append({"type": "provenance_lost", "version": v, "detail": "previous release had a PyPI attestation, this one does not"})
        if row["yanked"]:
            signals.append({"type": "yanked", "version": v, "detail": f"yanked: {row['yanked_reason']}"})
        if not row["tag"]:
            signals.append({"type": "no_matching_tag", "version": v, "detail": "no git tag matches this version"})
        prev_prov = prov
        rows.append(row)
    latest = (doc.get("info") or {}).get("version")
    res = {"ecosystem": "PyPI", "name": name, "latest": latest, "version_count": len(ordered), "versions": rows, "signals": signals}
    if latest and rels.get(latest):
        res["artifact"] = artifact_pypi(run, name, latest, rels[latest], tags, cfg, errors)
        a = res["artifact"] or {}
        for kind in ("sdist", "wheel"):
            c = a.get(kind) or {}
            if c.get("unexpected_code_only_in_artifact") or c.get("pth_files"):
                res["signals"].append({"type": "artifact_code_not_in_tree", "version": latest, "hard_gate_candidate": True,
                                       "detail": f"{kind}: {len(c.get('unexpected_code_only_in_artifact') or [])} code files not in the git tree; .pth files: {c.get('pth_files')}"})
            if c.get("modified_code_files"):
                res["signals"].append({"type": "artifact_code_differs_from_tree", "version": latest,
                                       "detail": f"{kind}: {len(c['modified_code_files'])} code files differ from the tagged tree"})
    return res


def artifact_pypi(run: Run, name: str, ver: str, files: list, tags: dict, cfg: dict, errors: list) -> dict:
    out = {}
    tag = find_tag(tags, name, ver)
    commit = tags.get(tag) if tag else None
    subdir = pkg_subdir(run, "PyPI", name)
    cap = int(cfg["acquire"]["max_artifact_mb"]) << 20
    sdist = next((f for f in files if f.get("packagetype") == "sdist"), None)
    wheel = next((f for f in files if f.get("packagetype") == "bdist_wheel" and f["filename"].endswith("-none-any.whl")), None)
    for kind, f, strip in (("sdist", sdist, 1), ("wheel", wheel, 0)):
        if not f:
            continue
        dest = os.path.join(run.artifacts, "pypi", re.sub(r"[^A-Za-z0-9_.\-]", "_", f["filename"]))
        tmpf = os.path.join(run.tmp, f["filename"])
        safe_call(download, f["url"], tmpf, cap, errors=errors, label=f"pypi {kind}")
        if not os.path.isfile(tmpf):
            continue
        rep = safe_extract(tmpf, dest, strip_components=strip)
        os.remove(tmpf)
        if not commit:
            out[kind] = {"extracted": rep, "artifact_dir": os.path.relpath(dest, run.root).replace(os.sep, "/"),
                         "note": "no tag matches this version; compare skipped"}
            continue
        sub = subdir
        if kind == "wheel":
            # wheels contain the import packages; compare them against src/ layout or the package root
            sub = os.path.join(subdir, "src").replace(os.sep, "/").strip("/") if os.path.isdir(os.path.join(run.src, subdir, "src")) else subdir
        cmp = safe_call(compare_artifact, run, dest, commit, sub, errors=errors, label=f"pypi {kind} compare")
        if cmp:
            cmp["basis"] = f"tag {tag}"
            out[kind] = cmp
    return out


# ------------------------------------------------------------------ crates.io

def analyze_crate(run: Run, p: dict, tags: dict, cfg: dict, errors: list) -> dict:
    name = p["name"]
    doc = http_request(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}")
    owners = safe_call(http_request, f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}/owners", errors=None, label="crate owners") or {}
    vers = sorted(doc.get("versions") or [], key=lambda v: v.get("created_at") or "")
    rows, signals, seen = [], [], Counter()
    for v in vers[:-20]:
        seen[(v.get("published_by") or {}).get("login")] += 1
    for v in vers[-20:]:
        pub = (v.get("published_by") or {}).get("login")
        if seen and pub and pub not in seen:
            signals.append({"type": "new_publisher", "version": v["num"], "detail": f"published by '{pub}', who had not published earlier versions"})
        seen[pub] += 1
        rows.append({"version": v["num"], "published": v.get("created_at"), "publisher": pub, "yanked": v.get("yanked"),
                     "tag": find_tag(tags, name, v["num"])})
    latest = (doc.get("crate") or {}).get("max_stable_version") or (vers[-1]["num"] if vers else None)
    res = {"ecosystem": "crates.io", "name": name, "latest": latest, "version_count": len(vers),
           "owners": [o.get("login") for o in owners.get("users") or []], "versions": rows, "signals": signals}
    if latest:
        dest = os.path.join(run.artifacts, "crates", f"{name}-{latest}")
        tmpf = os.path.join(run.tmp, f"{name}-{latest}.crate")
        if safe_call(download, f"https://static.crates.io/crates/{name}/{name}-{latest}.crate", tmpf,
                     int(cfg["acquire"]["max_artifact_mb"]) << 20, errors=errors, label="crate download"):
            safe_extract(tmpf, dest, strip_components=1)
            os.remove(tmpf)
            vcs = {}
            try:
                with open(os.path.join(dest, ".cargo_vcs_info.json"), encoding="utf-8") as f:
                    vcs = json.load(f)
            except (OSError, ValueError):
                pass
            sha = (vcs.get("git") or {}).get("sha1")
            cs = commit_status(run, sha)
            if sha and cs["exists"] is False:
                signals.append({"type": "vcs_commit_missing", "version": latest, "detail": f".cargo_vcs_info.json commit {sha[:12]} not in repo"})
            elif sha and cs["exists"] and not cs["on_branches"]:
                signals.append({"type": "vcs_commit_not_on_branch", "version": latest, "detail": f"commit {sha[:12]} is on no branch"})
            if (vcs.get("git") or {}).get("dirty"):
                signals.append({"type": "published_from_dirty_tree", "version": latest, "detail": "crate was packaged from a dirty working tree"})
            commit = sha if cs.get("exists") else tags.get(find_tag(tags, name, latest) or "")
            if commit:
                cmp = safe_call(compare_artifact, run, dest, commit, vcs.get("path_in_vcs") or pkg_subdir(run, "crates.io", name),
                                errors=errors, label="crate compare")
                if cmp:
                    cmp["basis"] = "cargo_vcs_info" if sha and cs.get("exists") else "tag"
                    res["artifact"] = cmp
                    if cmp.get("unexpected_code_only_in_artifact"):
                        signals.append({"type": "artifact_code_not_in_tree", "version": latest, "hard_gate_candidate": True,
                                        "detail": f"{len(cmp['unexpected_code_only_in_artifact'])} code files in the .crate are not in the git tree"})
    return res


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    errors: list = []
    tags = safe_call(all_tags, run, default={}, errors=errors, label="tags")
    results = []
    for p in own_packages(run)[:10]:
        fn = {"npm": analyze_npm, "PyPI": analyze_pypi, "crates.io": analyze_crate}.get(p["ecosystem"])
        if not fn:
            results.append({"ecosystem": p["ecosystem"], "name": p["name"], "status": "unassessable",
                            "detail": "registry forensics not implemented for this ecosystem"})
            continue
        r = safe_call(fn, run, p, tags, cfg, errors, errors=errors, label=f"{p['ecosystem']} {p['name']}")
        if r:
            r["confirmed_own_package"] = p.get("confirmed")
            results.append(r)
    out = {"packages": results,
           "hard_gate_candidates": [dict(s, package=r.get("name")) for r in results for s in r.get("signals", []) if s.get("hard_gate_candidate")],
           "errors": errors,
           "notes": "Artifact comparison uses git blob ids from the bare clone; files under build/dist folders are expected to differ."}
    run.write("releases.json", out)
    log(f"releases: {len(results)} packages analysed, {len(out['hard_gate_candidates'])} hard-gate candidates")


if __name__ == "__main__":
    main()
