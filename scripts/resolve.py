"""Deep mode, resolve tier: build complete dependency trees inside the sandbox.

Two jobs, each run in a hardened container whose only network exit is the allowlist
proxy for that ecosystem's registry:

1. Project lockfiles that are missing. Only the manifest files are copied into a staging
   folder (package.json, pyproject.toml / requirements*, go.mod/go.sum, Cargo.toml), so the
   project's own tool configuration (.npmrc, .yarnrc, pip.conf, uv.toml, .cargo/config,
   rust-toolchain) can neither redirect the resolver nor run anything. Resolution never runs
   install scripts or builds:
     npm    npm install --package-lock-only --ignore-scripts
     PyPI   uv pip compile --no-build   (refuses source-only packages instead of building them)
     Go     go mod download + go list -m (GOTOOLCHAIN=local, GOPROXY=proxy.golang.org only, CGO off)
     Cargo  cargo generate-lockfile     (build.rs is never run by lockfile generation)
   Maven/Gradle are not resolved: their resolution executes build logic.

2. Consumer trees: what a user actually gets when installing the project's own published
   package (latest version). npm: install --ignore-scripts --no-bin-links, then
   `npm audit signatures` (registry signatures and provenance attestations, verified
   cryptographically). PyPI: uv pip compile of name==version, wheels downloaded with
   --only-binary, and pypi-attestations verification of the release files. crates.io:
   generate-lockfile + fetch. The downloaded files stay on disk as data for the analyze
   tier (malcontent, GuardDog); nothing in them is executed.

Usage: python -I resolve.py <run_dir>
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, download, http_request, load_config, log, main_guard, own_packages, read_text,  # noqa: E402
                    run_from_argv, safe_call, walk_files)
from sandbox import CONTAINER_DIR, Sandbox, SandboxError, detect_engine, read_egress_log  # noqa: E402
import lockfiles as lf  # noqa: E402

TEST_DIR = re.compile(r"(^|/)(test|tests|__tests__|fixtures?|examples?|samples?|testdata|benchmarks?|docs?)(/|$)", re.I)
SKIP = {".git", "node_modules", "vendor", "bower_components", ".venv", "venv", "dist", "build", "target"}
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")


def _has_lock_above(files: set, d: str, names: tuple) -> bool:
    while True:
        if any((f"{d}/{n}" if d else n) in files for n in names):
            return True
        if not d:
            return False
        d = os.path.dirname(d)


def _copy(src_root: str, rels: list[str], dest: str) -> None:
    for rel in rels:
        s = os.path.join(src_root, rel)
        t = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(t), exist_ok=True)
        shutil.copyfile(s, t)  # regular files only (safe_extract never creates links)


def _label(rel_dir: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", rel_dir or "root")[:80]


class Resolver:
    def __init__(self, run: Run, cfg: dict, sb: Sandbox):
        self.run, self.cfg, self.sb = run, cfg, sb
        self.deep = cfg.get("deep") or {}
        self.timeout = int(self.deep.get("resolve_timeout_seconds", 900))
        self.stage = os.path.join(run.root, "resolve")
        self.items: list = []
        self.inv = lf.Inv()
        self.extra: dict = {}
        files = list(walk_files(run.src, skip_dirs=SKIP)) if os.path.isdir(run.src) else []
        self.files = [f.replace(os.sep, "/") for f in files]
        self.fileset = set(self.files)

    def item(self, **kw) -> dict:
        self.items.append(kw)
        return kw

    def _egress_summary(self, path: str) -> dict:
        return read_egress_log(path)

    # ------------------------------------------------------------ npm
    def npm_projects(self) -> None:
        dirs = sorted({os.path.dirname(f) for f in self.files if f.endswith("package.json") and os.path.basename(f) == "package.json"
                       and not TEST_DIR.search(f)})
        todo = [d for d in dirs if not _has_lock_above(self.fileset, d, NPM_LOCKS)]
        # keep only top-most directories: a workspace root resolves its members
        tops = [d for d in todo if not any(d != o and (o == "" or d.startswith(o + "/")) for o in todo)]
        for d in tops[: int(self.deep.get("max_manifests_per_ecosystem", 8))]:
            label = _label(d)
            work = os.path.join(self.stage, "npm-project", label)
            shutil.rmtree(work, ignore_errors=True)
            rels = [f for f in self.files if os.path.basename(f) == "package.json" and (d == "" or f.startswith(d + "/"))
                    and not TEST_DIR.search(f[len(d):])]
            _copy(self.run.src, rels, os.path.join(self.stage, "npm-project", "_tmp"))
            shutil.move(os.path.join(self.stage, "npm-project", "_tmp", d) if d else os.path.join(self.stage, "npm-project", "_tmp"), work)
            shutil.rmtree(os.path.join(self.stage, "npm-project", "_tmp"), ignore_errors=True)
            with self.sb.egress(["npm"], f"npm-{label}") as elog:
                rec = self.sb.run_tool(f"npm-lock-{label}", "node",
                                       ["sh", "-c", "npm install --package-lock-only --ignore-scripts --no-audit --no-fund "
                                        "--registry=https://registry.npmjs.org/ --cache /tmp/npm-cache --userconfig /dev/null 1>&2"],
                                       mounts=[(work, "/w", "rw")], network="egress", workdir="/w", timeout=self.timeout)
            lock = os.path.join(work, "package-lock.json")
            it = self.item(kind="project_lock", ecosystem="npm", manifest_dir=d or ".", status=rec["status"],
                           egress=self._egress_summary(elog), stderr_tail=rec.get("stderr_tail", "")[-800:])
            if os.path.isfile(lock):
                rel = f"resolved/npm/{label}/package-lock.json"
                self._keep(lock, rel)
                lf.parse_package_lock(self.inv, rel, read_text(os.path.join(self.run.root, rel), 64 << 20))
                it["lockfile"] = rel
            else:
                it["status"] = "failed"

    def npm_consumer(self, pkg: dict) -> None:
        name, ver = pkg["name"], pkg.get("latest_version")
        if not ver:
            return
        label = _label(f"{name}-{ver}")
        work = os.path.join(self.stage, "npm-consumer", label)
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        with open(os.path.join(work, "package.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "repo-risk-consumer", "version": "0.0.0", "private": True, "dependencies": {name: ver}}, f)
        cmd = ("npm install --ignore-scripts --no-bin-links --no-audit --no-fund --omit=dev --registry=https://registry.npmjs.org/ "
               "--cache /tmp/npm-cache --userconfig /dev/null 1>&2 && npm audit signatures --json --registry=https://registry.npmjs.org/ "
               "--cache /tmp/npm-cache --userconfig /dev/null; true")
        with self.sb.egress(["npm", "sigstore"], f"npmc-{label}") as elog:  # sigstore: provenance checks
            rec = self.sb.run_tool(f"npm-consumer-{label}", "node", ["sh", "-c", cmd], mounts=[(work, "/w", "rw")],
                                   network="egress", workdir="/w", timeout=self.timeout)
        it = self.item(kind="consumer_tree", ecosystem="npm", package=f"{name}@{ver}", status=rec["status"],
                       egress=self._egress_summary(elog), files_dir=os.path.relpath(work, self.run.root).replace(os.sep, "/"),
                       stderr_tail=rec.get("stderr_tail", "")[-800:])
        lock = os.path.join(work, "package-lock.json")
        if os.path.isfile(lock):
            rel = f"resolved/npm-consumer/{label}/package-lock.json"
            self._keep(lock, rel)
            lf.parse_package_lock(self.inv, rel, read_text(os.path.join(self.run.root, rel), 64 << 20))
            it["lockfile"] = rel
        try:
            sig = json.loads(open(os.path.join(self.run.root, rec["output"]), encoding="utf-8").read() or "null")
        except ValueError:
            sig = {"raw": read_text(os.path.join(self.run.root, rec["output"]), 20000)}
        it["audit_signatures"] = _summarise_npm_signatures(sig)
        if it.get("lockfile"):
            pk = (json.loads(read_text(os.path.join(self.run.root, it["lockfile"]), 64 << 20)).get("packages") or {})
            it["audit_signatures"]["packages_checked"] = sum(1 for k in pk if k)

    # ------------------------------------------------------------ PyPI
    def py_projects(self) -> None:
        cands = []
        for f in self.files:
            base, d = os.path.basename(f), os.path.dirname(f)
            if TEST_DIR.search(f) or _has_lock_above(self.fileset, d, PY_LOCKS):
                continue
            if base == "pyproject.toml" and "[project]" in read_text(os.path.join(self.run.src, f), 1 << 20):
                cands.append(f)
            elif re.match(r"^requirements[^/]*\.(in|txt)$", base):
                text = read_text(os.path.join(self.run.src, f), 1 << 20)
                lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "-"))]
                if lines and not all("==" in ln for ln in lines):
                    cands.append(f)
        for f in cands[: int(self.deep.get("max_manifests_per_ecosystem", 8))]:
            label = _label(f)
            work = os.path.join(self.stage, "py-project", label)
            shutil.rmtree(work, ignore_errors=True)
            os.makedirs(work)
            shutil.copyfile(os.path.join(self.run.src, f), os.path.join(work, os.path.basename(f)))
            extras = ["--all-extras"] if f.endswith("pyproject.toml") else []
            with self.sb.egress(["pypi"], f"py-{label}") as elog:
                rec = self.sb.run_tool(f"py-lock-{label}", "uv",
                                       ["uv", "pip", "compile", "--no-config", "--no-build", "--universal", *extras,
                                        "--index-url", "https://pypi.org/simple", "--cache-dir", "/tmp/uv",
                                        "-o", "/w/resolved.txt", os.path.basename(f)],
                                       mounts=[(work, "/w", "rw")], network="egress", workdir="/w", timeout=self.timeout)
            it = self.item(kind="project_lock", ecosystem="PyPI", manifest=f, status=rec["status"],
                           egress=self._egress_summary(elog), stderr_tail=rec.get("stderr_tail", "")[-800:])
            out = os.path.join(work, "resolved.txt")
            if os.path.isfile(out):
                rel = f"resolved/pypi/{label}/requirements.resolved.txt"
                self._keep(out, rel)
                lf.parse_requirements(self.inv, rel, read_text(os.path.join(self.run.root, rel)))
                it["lockfile"] = rel
            else:
                it["status"] = "failed"
                if "--no-build" in it["stderr_tail"] or "build" in it["stderr_tail"].lower():
                    it["reason"] = "resolution would require building a source package (executing its build backend); refused"

    def py_consumer(self, pkg: dict) -> None:
        name, ver = pkg["name"], pkg.get("latest_version")
        if not ver:
            return
        label = _label(f"{name}-{ver}")
        work = os.path.join(self.stage, "py-consumer", label)
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(os.path.join(work, "wheels"))
        with open(os.path.join(work, "req.in"), "w", encoding="utf-8") as f:
            f.write(f"{name}=={ver}\n")
        with self.sb.egress(["pypi"], f"pyc-{label}") as elog:
            rec = self.sb.run_tool(f"py-consumer-{label}", "uv",
                                   ["sh", "-c", "uv pip compile --no-config --no-build --index-url https://pypi.org/simple "
                                    "--cache-dir /tmp/uv -o /w/resolved.txt req.in 1>&2 && "
                                    "python -m pip download --only-binary=:all: --no-deps --no-cache-dir -q "
                                    "--index-url https://pypi.org/simple -d /tmp/wheels -r /w/resolved.txt 1>&2 && cp /tmp/wheels/* /w/wheels/"],
                                   mounts=[(work, "/w", "rw")], network="egress", workdir="/w", timeout=self.timeout)
        it = self.item(kind="consumer_tree", ecosystem="PyPI", package=f"{name}=={ver}", status=rec["status"],
                       egress=self._egress_summary(elog), files_dir=os.path.relpath(work, self.run.root).replace(os.sep, "/"),
                       stderr_tail=rec.get("stderr_tail", "")[-800:])
        out = os.path.join(work, "resolved.txt")
        if os.path.isfile(out):
            rel = f"resolved/pypi-consumer/{label}/requirements.resolved.txt"
            self._keep(out, rel)
            lf.parse_requirements(self.inv, rel, read_text(os.path.join(self.run.root, rel)))
            it["lockfile"] = rel
        it["wheels_downloaded"] = len(os.listdir(os.path.join(work, "wheels")))
        if it["wheels_downloaded"]:
            it["dist_info"] = self.wheel_metadata(work, label)
        it["attestations"] = self.py_attestations(name, ver, label)

    def wheel_metadata(self, work: str, label: str) -> dict:
        """Unpack only *.dist-info/ from the downloaded wheels (offline sandbox) so Syft can catalog
        the consumer tree like an installed site-packages; no package code is extracted."""
        rec = self.sb.run_tool(f"wheel-meta-{label}", "tools",
                               ["sh", "-c", "python -I /inner/wheel_meta.py /w/wheels /tmp/site && "
                                            "mkdir -p /w/site-packages && cp -r /tmp/site/. /w/site-packages/"],
                               mounts=[(work, "/w", "rw"), (os.path.join(CONTAINER_DIR, "inner"), "/inner", "ro")],
                               workdir="/tmp", timeout=600)
        try:
            out = json.loads(read_text(os.path.join(self.run.root, rec["output"])).strip().splitlines()[-1])
        except (ValueError, IndexError, KeyError, TypeError, AttributeError):
            out = {}
        return {"status": rec["status"], **out}

    def py_attestations(self, name: str, ver: str, label: str) -> dict:
        """Cryptographically verify PEP 740 attestations of each release file against the repo."""
        t = self.run.target
        repo_url = f"https://github.com/{t['owner']}/{t['repo']}"
        meta = http_request(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(ver)}/json", timeout=60)
        entries = [f for f in (meta.get("urls") or []) if re.fullmatch(r"[A-Za-z0-9._+-]+", f.get("filename", ""))]
        entries = entries[: int(self.deep.get("max_attestation_files", 8))]
        if not entries:
            return {"repository": repo_url, "files": {}, "note": "no release files listed"}
        # pypi-attestations does not honour proxy settings, so the host fetches each file and its
        # provenance as plain data and the container verifies them offline (bundled Sigstore root).
        work = os.path.join(self.stage, "py-attest", label)
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        status: dict = {}
        cap = int(self.cfg["acquire"]["max_artifact_mb"]) << 20
        for f in entries:
            fn = f["filename"]
            prov = safe_call(http_request, f"https://pypi.org/integrity/{urllib.parse.quote(name)}/{urllib.parse.quote(ver)}/"
                                           f"{fn}/provenance", timeout=60, default=None)
            if not prov:
                status[fn] = "no attestation published"
                continue
            with open(os.path.join(work, fn + ".provenance"), "w", encoding="utf-8") as fh:
                json.dump(prov, fh)
            if safe_call(download, f["url"], os.path.join(work, fn), cap, default=None) is None:
                status[fn] = "download failed"
        todo = [f["filename"] for f in entries if f["filename"] not in status]
        text = ""
        if todo:
            loop = " ".join(f"pypi-attestations verify pypi --offline --repository {repo_url} "
                            f"--provenance-file '/att/{fn}.provenance' '/att/{fn}' 2>&1; echo \"EXIT[{fn}]=$?\";" for fn in todo)
            rec = self.sb.run_tool(f"pypi-attestations-{label}", "tools", ["sh", "-c", loop],
                                   mounts=[(work, "/att", "ro")], timeout=900)
            text = read_text(os.path.join(self.run.root, rec["output"]), 200000)
            for fn, c in re.findall(r"EXIT\[([A-Za-z0-9._+-]+)\]=(\d+)", text):
                status[fn] = "verified" if c == "0" else "FAILED verification"
        return {"repository": repo_url, "files": status,
                "all_verified": bool(status) and all(v == "verified" for v in status.values()),
                "output_tail": text[-2000:],
                "note": "Each file's PEP 740 attestation is verified offline with Sigstore and must name this repository as "
                        "its publisher. 'FAILED verification' with a published attestation is serious: read output_tail."}

    # ------------------------------------------------------------ Go
    def go_projects(self) -> None:
        mods = [f for f in self.files if os.path.basename(f) == "go.mod" and not TEST_DIR.search(f)]
        cache = self.sb.volume("gomod")  # go marks module files read-only (chmod), which bind mounts refuse
        for f in mods[: int(self.deep.get("max_manifests_per_ecosystem", 8))]:
            d = os.path.dirname(f)
            label = _label(d)
            work = os.path.join(self.stage, "go-project", label)
            shutil.rmtree(work, ignore_errors=True)
            os.makedirs(work)
            for n in ("go.mod", "go.sum"):
                if (f"{d}/{n}" if d else n) in self.fileset:
                    shutil.copyfile(os.path.join(self.run.src, d, n), os.path.join(work, n))
            env = {"GOTOOLCHAIN": "local", "GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org",
                   "GOFLAGS": "-mod=mod", "CGO_ENABLED": "0", "GOMODCACHE": "/home/scanner/gomod", "GOCACHE": "/tmp/gocache",
                   "GOPATH": "/tmp/go", "GONOSUMCHECK": "", "GOPRIVATE": "", "GOINSECURE": "", "GOVCS": "*:off"}
            with self.sb.egress(["go"], f"go-{label}") as elog:
                rec = self.sb.run_tool(f"go-mod-{label}", "go",
                                       ["sh", "-c", "go mod download all 1>&2; go list -m -json all"],
                                       mounts=[(work, "/w", "rw"), (cache, "/home/scanner", "rw")], network="egress",
                                       workdir="/w", env=env, timeout=self.timeout)
            it = self.item(kind="project_lock", ecosystem="Go", manifest=f, status=rec["status"],
                           egress=self._egress_summary(elog), stderr_tail=rec.get("stderr_tail", "")[-800:])
            mods_json = read_text(os.path.join(self.run.root, rec["output"]), 64 << 20)
            n = 0
            for m in re.finditer(r"\{.*?\n\}", mods_json, re.S):
                try:
                    j = json.loads(m.group(0))
                except ValueError:
                    continue
                if j.get("Main") or not j.get("Version"):
                    continue
                self.inv.add("Go", j["Path"], j["Version"], f"resolved/go/{label}", direct=not j.get("Indirect"))
                n += 1
            it["modules"] = n
            it["module_cache_volume"] = cache
            if n == 0:
                it["status"] = "failed"

    # ------------------------------------------------------------ Cargo
    def cargo_projects(self) -> None:
        tomls = [f for f in self.files if os.path.basename(f) == "Cargo.toml" and not TEST_DIR.search(f)]
        dirs = [os.path.dirname(f) for f in tomls if not _has_lock_above(self.fileset, os.path.dirname(f), ("Cargo.lock",))]
        tops = [d for d in dirs if not any(d != o and (o == "" or d.startswith(o + "/")) for o in dirs)]
        for d in tops[: int(self.deep.get("max_manifests_per_ecosystem", 8))]:
            label = _label(d)
            work = os.path.join(self.stage, "cargo-project", label)
            shutil.rmtree(work, ignore_errors=True)
            rels = [f for f in tomls if d == "" or f.startswith(d + "/")]
            for rel in rels:
                sub = rel[len(d):].lstrip("/") if d else rel
                t = os.path.join(work, sub)
                os.makedirs(os.path.dirname(t), exist_ok=True)
                shutil.copyfile(os.path.join(self.run.src, rel), t)
                stub = os.path.join(os.path.dirname(t), "src")
                os.makedirs(stub, exist_ok=True)
                for n in ("lib.rs", "main.rs"):
                    open(os.path.join(stub, n), "a").close()
            self._cargo(work, label, "project_lock", manifest_dir=d or ".")

    def cargo_consumer(self, pkg: dict) -> None:
        name, ver = pkg["name"], pkg.get("latest_version")
        if not ver:
            return
        label = _label(f"{name}-{ver}")
        work = os.path.join(self.stage, "cargo-consumer", label)
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(os.path.join(work, "src"))
        open(os.path.join(work, "src", "lib.rs"), "w").close()
        with open(os.path.join(work, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write(f'[package]\nname = "repo-risk-consumer"\nversion = "0.0.0"\nedition = "2021"\n\n'
                    f'[dependencies]\n{json.dumps(name)} = "={ver}"\n')
        self._cargo(work, label, "consumer_tree", package=f"{name}@{ver}", fetch=True)

    def _cargo(self, work: str, label: str, kind: str, fetch: bool = False, **meta) -> None:
        # fetch unpacks crates inside the container's tmpfs (bind mounts on Windows refuse the
        # mtime/chmod cargo sets), then plain-copies the sources out as data for the scanners
        cmd = "cargo generate-lockfile 1>&2" + (
            " && cargo fetch 1>&2 && mkdir -p /w/crates && cp -r /tmp/cargo/registry/src/*/. /w/crates/" if fetch else "")
        env = {"CARGO_HOME": "/tmp/cargo", "CARGO_NET_GIT_FETCH_WITH_CLI": "false",
               "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse", "CARGO_TERM_COLOR": "never"}
        with self.sb.egress(["cargo"], f"cargo-{label}") as elog:
            rec = self.sb.run_tool(f"cargo-{kind}-{label}", "rust", ["sh", "-c", cmd], mounts=[(work, "/w", "rw")],
                                   network="egress", workdir="/w", env=env, timeout=self.timeout)
        it = self.item(kind=kind, ecosystem="crates.io", status=rec["status"], egress=self._egress_summary(elog),
                       stderr_tail=rec.get("stderr_tail", "")[-800:],
                       files_dir=os.path.relpath(work, self.run.root).replace(os.sep, "/") if fetch else None, **meta)
        lock = os.path.join(work, "Cargo.lock")
        if os.path.isfile(lock):
            rel = f"resolved/cargo{'-consumer' if kind == 'consumer_tree' else ''}/{label}/Cargo.lock"
            self._keep(lock, rel)
            lf.parse_toml_packages(self.inv, rel, read_text(os.path.join(self.run.root, rel), 64 << 20), "crates.io")
            it["lockfile"] = rel
        else:
            it["status"] = "failed"

    # ------------------------------------------------------------ helpers
    def _keep(self, path: str, rel: str) -> None:
        dest = os.path.join(self.run.root, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(path, dest)


def _summarise_npm_signatures(sig) -> dict:
    if not isinstance(sig, dict):
        return {"status": "unavailable", "raw": str(sig)[:500]}
    if sig.get("error"):
        return {"status": "error", "error": json.dumps(sig["error"])[:600]}
    inv = sig.get("invalid") or []
    missing = sig.get("missing") or []
    return {
        "status": "ok",
        "invalid_signatures": [{"name": x.get("name"), "version": x.get("version"), "code": x.get("code")} for x in inv][:200],
        "missing_signatures": [{"name": x.get("name"), "version": x.get("version")} for x in missing][:200],
        "note": "npm audit signatures verifies each installed package's registry signature and, where present, its "
                "provenance attestation; packages not listed as invalid or missing verified.",
    }


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    deep = cfg.get("deep") or {}
    out: dict = {"mode": "deep"}
    eng = detect_engine(cfg)
    out["engine"] = eng
    if not eng.get("ok"):
        out["status"] = "engine_unavailable"
        run.write("resolve.json", out)
        log(f"resolve: no container engine ({eng.get('error')})")
        return
    sb = Sandbox(run, cfg, eng)
    r = Resolver(run, cfg, sb)
    steps = [("npm projects", r.npm_projects), ("python projects", r.py_projects),
             ("go modules", r.go_projects), ("cargo projects", r.cargo_projects)]
    if deep.get("consumer_trees", True):
        for p in own_packages(run)[:5]:
            fn = {"npm": r.npm_consumer, "PyPI": r.py_consumer, "crates.io": r.cargo_consumer}.get(p.get("ecosystem"))
            if fn and p.get("confirmed", True):
                steps.append((f"consumer {p['ecosystem']} {p['name']}", lambda fn=fn, p=p: fn(p)))
    errors = []
    try:
        for label, fn in steps:
            try:
                fn()
            except (SandboxError, OSError, ValueError) as e:
                errors.append(f"{label}: {type(e).__name__}: {e}"[:400])
                log(f"resolve: {label} failed: {e}")
    finally:
        sb.cleanup()
    deps = sorted(r.inv.deps.values(), key=lambda d: (d["ecosystem"], d["name"], d["version"]))
    denied = [dict(d, step=i.get("manifest") or i.get("manifest_dir") or i.get("package"))
              for i in r.items for d in (i.get("egress") or {}).get("denied", [])]
    out.update({
        "status": "ok",
        "items": r.items,
        "dependency_count": len(deps),
        "dependencies": deps,
        "non_registry_sources": r.inv.non_registry_sources[:300],
        "install_script_dependencies": r.inv.install_script_deps[:300],
        "egress_denied": denied[:200],
        "sandbox_runs": sb.log,
        "errors": errors,
        "notes": "Resolved in hardened containers from manifest-only copies; no install scripts or builds were run. "
                 "Consumer trees are the published package's own dependency tree as an end user installs it.",
    })
    run.write("resolve.json", out)
    log(f"resolve: {len(r.items)} items, {len(deps)} resolved dependencies, {len(denied)} denied egress attempts")


if __name__ == "__main__":
    main()
