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
   tier (malcontent, GuardDog); nothing in them is executed. The consumer-tree builders
   live in resolve_consumers.py.

Usage: python -I resolve.py <run_dir>
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path, PurePosixPath
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import resolve_consumers  # noqa: E402
from common import Run, Status, load_config, log, main_guard, own_packages, read_text, run_from_argv, walk_files  # noqa: E402
from dependencies import Inventory, OsvScanner, PackageId, Sighting  # noqa: E402
from sandbox import Sandbox, SandboxError, detect_engine, read_egress_log  # noqa: E402

TEST_DIR = re.compile(r"(^|/)(test|tests|__tests__|fixtures?|examples?|samples?|testdata|benchmarks?|docs?)(/|$)", re.I)
SKIP = {".git", "node_modules", "vendor", "bower_components", ".venv", "venv", "dist", "build", "target"}
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")
NPM_LOCK_COMMAND = (
    "npm install --package-lock-only --ignore-scripts --no-audit --no-fund "
    "--registry=https://registry.npmjs.org/ --cache /tmp/npm-cache --userconfig /dev/null 1>&2"
)
GO_RESOLVE_ENV = {
    "GOTOOLCHAIN": "local",
    "GOPROXY": "https://proxy.golang.org",
    "GOSUMDB": "sum.golang.org",
    "GOFLAGS": "-mod=mod",
    "CGO_ENABLED": "0",
    "GOMODCACHE": "/home/scanner/gomod",
    "GOCACHE": "/tmp/gocache",
    "GOPATH": "/tmp/go",
    "GONOSUMCHECK": "",
    "GOPRIVATE": "",
    "GOINSECURE": "",
    "GOVCS": "*:off",
}
CARGO_ENV = {
    "CARGO_HOME": "/tmp/cargo",
    "CARGO_NET_GIT_FETCH_WITH_CLI": "false",
    "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse",
    "CARGO_TERM_COLOR": "never",
}


def parent_dir(rel: str) -> str:
    """The directory of a relative POSIX path, "" for the root."""
    parent = PurePosixPath(rel).parent.as_posix()
    return "" if parent == "." else parent


def _has_lock_above(files: set, directory: str, names: tuple) -> bool:
    while True:
        if any((f"{directory}/{name}" if directory else name) in files for name in names):
            return True
        if not directory:
            return False
        directory = parent_dir(directory)


def _top_dirs(dirs: list[str]) -> list[str]:
    """Only the top-most directories: a workspace root resolves its members."""
    return [
        directory
        for directory in dirs
        if not any(directory != other and (other == "" or directory.startswith(other + "/")) for other in dirs)
    ]


def _copy(src_root: Path, rels: list[str], dest: Path) -> None:
    for rel in rels:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_root / rel, target)  # regular files only (safe_extract never creates links)


def label_for(rel_dir: str) -> str:
    """A file-name-safe label for a directory or package."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", rel_dir or "root")[:80]


def fresh_dir(path: Path) -> Path:
    """Remove path if it exists and create it empty."""
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


class Resolver:
    """Resolves the dependency trees of one run and collects the results."""

    def __init__(self, run: Run, config: dict, sandbox: Sandbox) -> None:
        self.run, self.config, self.sandbox = run, config, sandbox
        self.deep = config.get("deep") or {}
        self.timeout = int(self.deep.get("resolve_timeout_seconds", 900))
        self.max_manifests = int(self.deep.get("max_manifests_per_ecosystem", 8))
        self.stage = run.root / "resolve"
        self.items: list = []
        self.inventory = Inventory()
        self.lockfiles: list[str] = []  # resolved lockfiles (run-relative), inventoried by osv-scanner
        self.files = list(walk_files(run.src, skip_dirs=SKIP)) if run.src.is_dir() else []
        self.fileset = set(self.files)

    @staticmethod
    def label(text: str) -> str:
        """A file-name-safe label for a directory or package."""
        return label_for(text)

    def fresh_work(self, kind: str, label: str) -> Path:
        """An empty staging directory for one resolution."""
        return fresh_dir(self.stage / kind / label)

    def item(self, **fields: Any) -> dict:
        """Record one resolution result."""
        self.items.append(fields)
        return fields

    def lock_item(self, record: dict, egress_log: str | Path, **fields: Any) -> dict:
        """Record a result with the sandbox run's status, egress summary and stderr tail."""
        return self.item(
            **fields,
            status=record["status"],
            egress=read_egress_log(egress_log),
            stderr_tail=record.get("stderr_tail", "")[-800:],
        )

    def relative(self, path: Path) -> str:
        """A path inside the run directory, relative to it, in POSIX form."""
        return path.relative_to(self.run.root).as_posix()

    def keep(self, path: Path, rel: str) -> str:
        """Copy a resolved lockfile into the run directory at rel; return its text."""
        dest = self.run.root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        return read_text(dest, 64 << 20)

    def keep_lockfile(self, path: Path, rel: str) -> None:
        """Copy a resolved lockfile into the run directory at rel, to be inventoried by osv-scanner."""
        self.keep(path, rel)
        self.lockfiles.append(rel)

    def record_output(self, record: dict, limit: int = 4 << 20) -> str:
        """The captured stdout of a sandbox run."""
        return read_text(self.run.root / record["output"], limit)

    # ------------------------------------------------------------ npm
    def npm_projects(self) -> None:
        """Lock npm projects that have no lockfile of their own."""
        dirs = sorted(
            {
                parent_dir(rel)
                for rel in self.files
                if PurePosixPath(rel).name == "package.json" and not TEST_DIR.search(rel)
            }
        )
        todo = [directory for directory in dirs if not _has_lock_above(self.fileset, directory, NPM_LOCKS)]
        staging = self.stage / "npm-project" / "_tmp"
        for directory in _top_dirs(todo)[: self.max_manifests]:
            label = label_for(directory)
            work = self.stage / "npm-project" / label
            shutil.rmtree(work, ignore_errors=True)
            rels = [
                rel
                for rel in self.files
                if PurePosixPath(rel).name == "package.json"
                and (directory == "" or rel.startswith(directory + "/"))
                and not TEST_DIR.search(rel[len(directory) :])
            ]
            _copy(self.run.src, rels, staging)
            shutil.move(staging / directory if directory else staging, work)
            shutil.rmtree(staging, ignore_errors=True)
            with self.sandbox.egress(["npm"], f"npm-{label}") as egress_log:
                record = self.sandbox.run_tool(
                    f"npm-lock-{label}",
                    "node",
                    ["sh", "-c", NPM_LOCK_COMMAND],
                    mounts=[(work, "/w", "rw")],
                    network="egress",
                    workdir="/w",
                    timeout=self.timeout,
                )
            lock = work / "package-lock.json"
            item = self.lock_item(
                record, egress_log, kind="project_lock", ecosystem="npm", manifest_dir=directory or "."
            )
            if lock.is_file():
                rel = f"resolved/npm/{label}/package-lock.json"
                self.keep_lockfile(lock, rel)
                item["lockfile"] = rel
            else:
                item["status"] = Status.FAILED

    # ------------------------------------------------------------ PyPI
    def _py_candidates(self) -> list[str]:
        return [
            rel
            for rel in self.files
            if not TEST_DIR.search(rel)
            and not _has_lock_above(self.fileset, parent_dir(rel), PY_LOCKS)
            and self._needs_py_lock(rel)
        ]

    def _needs_py_lock(self, rel: str) -> bool:
        """Whether rel is a pyproject.toml with a [project] table, or a requirements file with unpinned lines."""
        base = PurePosixPath(rel).name
        if base == "pyproject.toml" and "[project]" in read_text(self.run.src / rel, 1 << 20):
            return True
        if not re.match(r"^requirements[^/]*\.(in|txt)$", base):
            return False
        text = read_text(self.run.src / rel, 1 << 20)
        lines = [line for line in text.splitlines() if line.strip() and not line.strip().startswith(("#", "-"))]
        return bool(lines) and not all("==" in line for line in lines)

    def py_projects(self) -> None:
        """Compile Python manifests without pinned versions into resolved requirements."""
        for rel in self._py_candidates()[: self.max_manifests]:
            label = label_for(rel)
            work = fresh_dir(self.stage / "py-project" / label)
            manifest = PurePosixPath(rel).name
            shutil.copyfile(self.run.src / rel, work / manifest)
            extras = ["--all-extras"] if rel.endswith("pyproject.toml") else []
            with self.sandbox.egress(["pypi"], f"py-{label}") as egress_log:
                record = self.sandbox.run_tool(
                    f"py-lock-{label}",
                    "uv",
                    ["uv", "pip", "compile", "--no-config", "--no-build", "--universal", *extras]
                    + ["--index-url", "https://pypi.org/simple", "--cache-dir", "/tmp/uv"]
                    + ["-o", "/w/resolved.txt", manifest],
                    mounts=[(work, "/w", "rw")],
                    network="egress",
                    workdir="/w",
                    timeout=self.timeout,
                )
            item = self.lock_item(record, egress_log, kind="project_lock", ecosystem="PyPI", manifest=rel)
            resolved = work / "resolved.txt"
            if resolved.is_file():
                lock_rel = f"resolved/pypi/{label}/requirements.resolved.txt"
                self.keep_lockfile(resolved, lock_rel)
                item["lockfile"] = lock_rel
            else:
                item["status"] = Status.FAILED
                if "--no-build" in item["stderr_tail"] or "build" in item["stderr_tail"].lower():
                    item["reason"] = (
                        "resolution would require building a source package (executing its build backend); refused"
                    )

    # ------------------------------------------------------------ Go
    def _parse_go_modules(self, text: str, label: str) -> int:
        count = 0
        for match in re.finditer(r"\{.*?\n\}", text, re.S):
            try:
                module = json.loads(match.group(0))
            except ValueError:
                continue
            if module.get("Main") or not module.get("Version"):
                continue
            # `go list -m -json` is Go's own module graph: recorded as reported, versions without the "v"
            self.inventory.add(
                PackageId("Go", module["Path"], module["Version"].removeprefix("v")),
                Sighting(f"resolved/go/{label}", direct=not module.get("Indirect"), resolution="go list -m"),
            )
            count += 1
        return count

    def go_projects(self) -> None:
        """Download and list the module graph of each go.mod."""
        mods = [rel for rel in self.files if PurePosixPath(rel).name == "go.mod" and not TEST_DIR.search(rel)]
        cache = self.sandbox.volume("gomod")  # go marks module files read-only (chmod), which bind mounts refuse
        for rel in mods[: self.max_manifests]:
            directory = parent_dir(rel)
            label = label_for(directory)
            work = fresh_dir(self.stage / "go-project" / label)
            for name in ("go.mod", "go.sum"):
                if (f"{directory}/{name}" if directory else name) in self.fileset:
                    shutil.copyfile(self.run.src / directory / name, work / name)
            with self.sandbox.egress(["go"], f"go-{label}") as egress_log:
                record = self.sandbox.run_tool(
                    f"go-mod-{label}",
                    "go",
                    ["sh", "-c", "go mod download all 1>&2; go list -m -json all"],
                    mounts=[(work, "/w", "rw"), (cache, "/home/scanner", "rw")],
                    network="egress",
                    workdir="/w",
                    env=GO_RESOLVE_ENV,
                    timeout=self.timeout,
                )
            item = self.lock_item(record, egress_log, kind="project_lock", ecosystem="Go", manifest=rel)
            count = self._parse_go_modules(self.record_output(record, 64 << 20), label)
            item["modules"] = count
            item["module_cache_volume"] = cache
            if count == 0:
                item["status"] = Status.FAILED

    # ------------------------------------------------------------ Cargo
    def cargo_projects(self) -> None:
        """Generate Cargo.lock for crates without one, from manifest-only copies with stub sources."""
        tomls = [rel for rel in self.files if PurePosixPath(rel).name == "Cargo.toml" and not TEST_DIR.search(rel)]
        dirs = [parent_dir(rel) for rel in tomls if not _has_lock_above(self.fileset, parent_dir(rel), ("Cargo.lock",))]
        for directory in _top_dirs(dirs)[: self.max_manifests]:
            label = label_for(directory)
            work = self.stage / "cargo-project" / label
            shutil.rmtree(work, ignore_errors=True)
            for rel in tomls:
                if directory and not rel.startswith(directory + "/"):
                    continue
                target = work / (rel[len(directory) :].lstrip("/") if directory else rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(self.run.src / rel, target)
                stub = target.parent / "src"
                stub.mkdir(parents=True, exist_ok=True)
                for name in ("lib.rs", "main.rs"):
                    (stub / name).touch()
            self.cargo(work, label, "project_lock", manifest_dir=directory or ".")

    def cargo(self, work: Path, label: str, kind: str, fetch: bool = False, **meta: Any) -> None:
        """Generate a Cargo.lock in work (and with fetch, copy the crate sources out as data)."""
        # fetch unpacks crates inside the container's tmpfs (bind mounts on Windows refuse the
        # mtime/chmod cargo sets), then plain-copies the sources out as data for the scanners
        cmd = "cargo generate-lockfile 1>&2" + (
            " && cargo fetch 1>&2 && mkdir -p /w/crates && cp -r /tmp/cargo/registry/src/*/. /w/crates/"
            if fetch
            else ""
        )
        with self.sandbox.egress(["cargo"], f"cargo-{label}") as egress_log:
            record = self.sandbox.run_tool(
                f"cargo-{kind}-{label}",
                "rust",
                ["sh", "-c", cmd],
                mounts=[(work, "/w", "rw")],
                network="egress",
                workdir="/w",
                env=CARGO_ENV,
                timeout=self.timeout,
            )
        item = self.lock_item(
            record,
            egress_log,
            kind=kind,
            ecosystem="crates.io",
            files_dir=self.relative(work) if fetch else None,
            **meta,
        )
        lock = work / "Cargo.lock"
        if lock.is_file():
            rel = f"resolved/cargo{'-consumer' if kind == 'consumer_tree' else ''}/{label}/Cargo.lock"
            self.keep_lockfile(lock, rel)
            item["lockfile"] = rel
        else:
            item["status"] = Status.FAILED


def _steps(resolver: Resolver, run: Run, deep: dict) -> list:
    steps = [
        ("npm projects", resolver.npm_projects),
        ("python projects", resolver.py_projects),
        ("go modules", resolver.go_projects),
        ("cargo projects", resolver.cargo_projects),
    ]
    if deep.get("consumer_trees", True):
        builders = {
            "npm": resolve_consumers.npm_consumer,
            "PyPI": resolve_consumers.py_consumer,
            "crates.io": resolve_consumers.cargo_consumer,
        }
        for package in own_packages(run)[:5]:
            builder = builders.get(package.get("ecosystem"))
            if builder and package.get("confirmed", True):
                steps.append(
                    (
                        f"consumer {package['ecosystem']} {package['name']}",
                        lambda builder=builder, package=package: builder(resolver, package),
                    )
                )
    return steps


@main_guard
def main() -> None:
    """Resolve the project's and its consumers' dependency trees and write data/resolve.json."""
    run = run_from_argv(__doc__)
    config = load_config()
    out: dict = {"mode": "deep"}
    engine = detect_engine(config)
    out["engine"] = engine
    if not engine.get("ok"):
        out["status"] = "engine_unavailable"
        run.write("resolve.json", out)
        log(f"resolve: no container engine ({engine.get('error')})")
        return
    sandbox = Sandbox(run, config, engine)
    resolver = Resolver(run, config, sandbox)
    errors = []
    try:
        for label, func in _steps(resolver, run, config.get("deep") or {}):
            try:
                func()
            except (SandboxError, OSError, ValueError) as error:
                errors.append(f"{label}: {type(error).__name__}: {error}"[:400])
                log(f"resolve: {label} failed: {error}")
    finally:
        sandbox.cleanup()
    osv_record = OsvScanner(run).scan_lockfiles(resolver.inventory, resolver.lockfiles, "osv-scanner-resolved")
    deps = resolver.inventory.sorted_deps()
    denied = [
        dict(attempt, step=item.get("manifest") or item.get("manifest_dir") or item.get("package"))
        for item in resolver.items
        for attempt in (item.get("egress") or {}).get("denied", [])
    ]
    out.update(
        {
            "status": Status.OK,
            "items": resolver.items,
            "dependency_count": len(deps),
            "dependencies": deps,
            "lockfiles": resolver.lockfiles,
            "osv_scanner": osv_record,
            "non_registry_sources": resolver.inventory.non_registry_sources[:300],
            "egress_denied": denied[:200],
            "sandbox_runs": sandbox.log,
            "errors": errors,
            "notes": "Resolved in hardened containers from manifest-only copies; no install scripts or builds were "
            "run. Consumer trees are the published package's own dependency tree as an end user installs it.",
        }
    )
    run.write("resolve.json", out)
    log(
        f"resolve: {len(resolver.items)} items, {len(deps)} resolved dependencies, {len(denied)} denied egress attempts"
    )


if __name__ == "__main__":
    main()
