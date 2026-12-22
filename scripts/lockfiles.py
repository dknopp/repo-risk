"""Build a dependency inventory from lockfiles and manifests by parsing them as text.

Never runs a package manager, resolver or build tool. If a project has no lockfile,
its dependencies are recorded as unresolved ranges, and the dependency graph is later
taken from deps.dev (which resolves published versions server-side).

Usage: python -I lockfiles.py <run_dir>
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import log, main_guard, read_text, run_from_argv, walk_files  # noqa: E402

TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|examples?|samples?|docs?)/", re.I)
DEPSDEV_SYSTEM = {
    "npm": "NPM",
    "PyPI": "PYPI",
    "crates.io": "CARGO",
    "Go": "GO",
    "Maven": "MAVEN",
    "NuGet": "NUGET",
    "RubyGems": "RUBYGEMS",
}
NPM_REGISTRIES = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
SKIP_DIRS = {".git", "node_modules", "vendor", "bower_components", ".venv", "venv"}
GO_SUM_MIN_FIELDS = 2


class Inv:
    """The dependency inventory: resolved dependencies plus everything noteworthy found on the way."""

    def __init__(self) -> None:
        self.deps: dict = {}
        self.unresolved: list = []
        self.lockfiles: list = []
        self.install_script_deps: list = []
        self.non_registry_sources: list = []
        self.parse_errors: list = []

    def add(  # noqa: PLR0913 - the dependency's identity, its source and two flags, used by every parser
        self,
        ecosystem: str,
        name: str,
        version: str,
        src: str,
        *,
        direct: bool | None = None,
        dev: bool | None = None,
        **extra: object,
    ) -> None:
        """Record one dependency version seen in src (merging with earlier sightings)."""
        if not name or not version:
            return
        version = version.strip().strip('"').strip("'")
        if ecosystem in ("Go", "Packagist") and version.startswith("v"):
            version = version[1:]
        key = (ecosystem, name, version)
        dep = self.deps.get(key)
        if not dep:
            dep = self.deps[key] = {
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "sources": [],
                "direct": False,
                "dev_only": True,
                "in_test_dir": True,
            }
        if src not in dep["sources"]:
            dep["sources"].append(src)
        if direct:
            dep["direct"] = True
        if dev is False or dev is None:
            dep["dev_only"] = False
        if not TEST_DIR.search(src):
            dep["in_test_dir"] = False
        for field, value in extra.items():
            if value:
                dep[field] = value


def _split_spec(spec: str) -> str:
    spec = spec.strip().strip('"').strip("'")
    separator = spec.rfind("@")
    return spec[:separator] if separator > 0 else spec


def _walk_npm_v1(inv: Inv, rel: str, deps: dict, top: bool) -> None:
    for name, entry in (deps or {}).items():
        inv.add("npm", name, entry.get("version"), rel, direct=top, dev=entry.get("dev", False))
        resolved = entry.get("resolved") or ""
        if resolved and not resolved.startswith(NPM_REGISTRIES):
            inv.non_registry_sources.append(
                {"name": name, "version": entry.get("version"), "resolved": resolved[:300], "source": rel}
            )
        _walk_npm_v1(inv, rel, entry.get("dependencies"), False)


def parse_package_lock(inv: Inv, rel: str, text: str) -> None:
    """package-lock.json / npm-shrinkwrap.json (lockfile v2/v3 "packages", or v1 nested "dependencies")."""
    lock = json.loads(text)
    if "packages" not in lock:
        _walk_npm_v1(inv, rel, lock.get("dependencies"), True)
        return
    root = (lock.get("packages") or {}).get("", {})
    direct = set((root.get("dependencies") or {}).keys()) | set((root.get("devDependencies") or {}).keys())
    for path, entry in lock["packages"].items():
        if not path or entry.get("link"):
            continue
        name = entry.get("name") or path.split("node_modules/")[-1]
        version = entry.get("version")
        inv.add(
            "npm",
            name,
            version,
            rel,
            direct=name in direct and path == f"node_modules/{name}",
            dev=entry.get("dev", False),
            has_install_script=entry.get("hasInstallScript"),
        )
        if entry.get("hasInstallScript"):
            inv.install_script_deps.append({"ecosystem": "npm", "name": name, "version": version, "source": rel})
        resolved = entry.get("resolved") or ""
        if resolved and not resolved.startswith(NPM_REGISTRIES):
            inv.non_registry_sources.append(
                {"name": name, "version": version, "resolved": resolved[:300], "source": rel}
            )


def _yarn_entry_name(header: str) -> str | None:
    first = header.rstrip()[:-1].split(",")[0].strip().strip('"')
    if first.startswith("__metadata") or "@workspace:" in first or "@portal:" in first or "@link:" in first:
        return None
    spec = re.sub(r"@(npm|patch|workspace|portal|link|file)$", "", _split_spec(first))
    return spec.split("@npm:")[0]


def parse_yarn_lock(inv: Inv, rel: str, text: str) -> None:
    """yarn.lock, classic and berry."""
    name = None
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            name = _yarn_entry_name(line)
            continue
        match = re.match(r'^\s{2}version:?\s+"?([^"\s]+)"?', line)
        if match and name:
            inv.add("npm", name, match.group(1), rel)
        match = re.match(r'^\s{2}resolved:?\s+"?([^"\s]+)"?', line)
        if match and name and not match.group(1).startswith(NPM_REGISTRIES):
            inv.non_registry_sources.append({"name": name, "resolved": match.group(1)[:300], "source": rel})


PNPM_KEY = re.compile(r"^\s{2}['\"]?/?((?:@[^/@\s'\"]+/)?[^/@\s'\"(]+)[@/](\d[^:'\"(\s]*)")


def parse_pnpm_lock(inv: Inv, rel: str, text: str) -> None:
    """pnpm-lock.yaml: the package keys under packages: and snapshots:."""
    section = None
    for line in text.splitlines():
        if re.match(r"^\S", line):
            section = line.split(":")[0].strip()
            continue
        if section in ("packages", "snapshots"):
            match = PNPM_KEY.match(line)
            if match:
                inv.add("npm", match.group(1), match.group(2), rel)


def parse_toml_packages(inv: Inv, rel: str, text: str, ecosystem: str) -> None:
    """TOML lockfiles with [[package]] tables: Cargo.lock, poetry.lock, uv.lock, pdm.lock."""
    for package in tomllib.loads(text).get("package", []):
        name, version = package.get("name"), package.get("version")
        source = package.get("source")
        if ecosystem == "crates.io":
            if not source:  # workspace member, not a dependency
                continue
            if not str(source).startswith("registry+"):
                inv.non_registry_sources.append(
                    {"name": name, "version": version, "resolved": str(source)[:300], "source": rel}
                )
        if ecosystem == "PyPI" and isinstance(source, dict):
            if source.get("editable") or source.get("virtual"):
                continue
            if source.get("git") or source.get("url") or source.get("path"):
                inv.non_registry_sources.append(
                    {"name": name, "version": version, "resolved": json.dumps(source)[:300], "source": rel}
                )
        dev = (package.get("category") == "dev") if "category" in package else None
        inv.add(ecosystem, name, version, rel, dev=dev)


def parse_requirements(inv: Inv, rel: str, text: str) -> None:
    """requirements*.txt: pinned lines become dependencies, the rest unresolved specs."""
    for raw_line in text.splitlines():
        line = raw_line.split("#")[0].strip()
        if not line or line.startswith("-"):
            if line.startswith(("-e", "--editable")) or "git+" in line:
                inv.non_registry_sources.append({"resolved": line[:300], "source": rel})
            continue
        match = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*===?\s*([A-Za-z0-9_.+!\-]+)", line)
        if match:
            inv.add("PyPI", re.sub(r"\[.*\]", "", match.group(1)), match.group(2), rel, direct=True)
        elif re.match(r"^[A-Za-z0-9_.\-]+", line):
            inv.unresolved.append({"ecosystem": "PyPI", "spec": line[:200], "source": rel})


def parse_pipfile_lock(inv: Inv, rel: str, text: str) -> None:
    """Pipfile.lock: default and develop sections."""
    lock = json.loads(text)
    for section, dev in (("default", False), ("develop", True)):
        for name, entry in (lock.get(section) or {}).items():
            version = (entry.get("version") or "").lstrip("=")
            if version:
                inv.add("PyPI", name, version, rel, dev=dev)


def parse_go(inv: Inv, rel: str, text: str, direct: set) -> None:
    """go.sum: every module version listed (go.mod-only hash lines skipped)."""
    seen = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= GO_SUM_MIN_FIELDS and not parts[1].endswith("/go.mod"):
            key = (parts[0], parts[1])
            if key not in seen:
                seen.add(key)
                inv.add("Go", parts[0], parts[1].replace("+incompatible", ""), rel, direct=parts[0] in direct)


def go_mod_requires(text: str) -> set:
    """The modules a go.mod requires directly (not // indirect)."""
    required, in_block = set(), False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if in_block or stripped.startswith("require "):
            parts = stripped.replace("require ", "").split()
            if parts and "// indirect" not in stripped:
                required.add(parts[0])
    return required


def parse_gemfile_lock(inv: Inv, rel: str, text: str) -> None:
    """Gemfile.lock: the gems under specs:."""
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        match = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
        if in_specs and match:
            inv.add("RubyGems", match.group(1), match.group(2).split("-")[0], rel)


def parse_composer_lock(inv: Inv, rel: str, text: str) -> None:
    """composer.lock: packages and packages-dev."""
    lock = json.loads(text)
    for section, dev in (("packages", False), ("packages-dev", True)):
        for entry in lock.get(section) or []:
            inv.add("Packagist", entry.get("name"), entry.get("version"), rel, dev=dev)


def parse_nuget_lock(inv: Inv, rel: str, text: str) -> None:
    """packages.lock.json: every framework's dependencies except project references."""
    lock = json.loads(text)
    for deps in (lock.get("dependencies") or {}).values():
        for name, entry in deps.items():
            if entry.get("type") != "Project":
                inv.add("NuGet", name, entry.get("resolved"), rel, direct=entry.get("type") == "Direct")


def parse_gradle_lock(inv: Inv, rel: str, text: str) -> None:
    """gradle.lockfile: group:artifact:version lines."""
    for line in text.splitlines():
        match = re.match(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)=", line)
        if match:
            inv.add("Maven", f"{match.group(1)}:{match.group(2)}", match.group(3), rel)


def parse_pom(inv: Inv, rel: str, text: str) -> None:
    """pom.xml: declared dependencies (unresolved when the version is a property)."""
    for match in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        block = match.group(1)
        group = re.search(r"<groupId>\s*([^<]+)</groupId>", block)
        artifact = re.search(r"<artifactId>\s*([^<]+)</artifactId>", block)
        version = re.search(r"<version>\s*([^<]+)</version>", block)
        if not (group and artifact):
            continue
        coordinate = f"{group.group(1).strip()}:{artifact.group(1).strip()}"
        if version and "${" not in version.group(1):
            inv.add("Maven", coordinate, version.group(1).strip(), rel, direct=True)
        else:
            inv.unresolved.append({"ecosystem": "Maven", "spec": coordinate, "source": rel})


def parse_pubspec_lock(inv: Inv, rel: str, text: str) -> None:
    """pubspec.lock: package names and versions."""
    name = None
    for line in text.splitlines():
        match = re.match(r"^  ([A-Za-z0-9_]+):\s*$", line)
        if match:
            name = match.group(1)
        match = re.match(r'^    version: "?([^"\s]+)"?', line)
        if match and name:
            inv.add("Pub", name, match.group(1), rel)


# --------------------------------------------------------------------------- manifests / own packages

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")


class Manifests:
    """The project's own publishable packages and its build/install hooks, read from manifests."""

    def __init__(self, unresolved: list) -> None:
        self.own: list = []
        self.hooks: list = []
        self.unresolved = unresolved

    def package_json(self, rel: str, text: str, has_lock: bool) -> None:
        """Lifecycle scripts, the package itself, and (without a lockfile) its dependency ranges."""
        manifest = json.loads(text)
        scripts = manifest.get("scripts") or {}
        found = {key: scripts[key] for key in LIFECYCLE if key in scripts}
        if found:
            self.hooks.append({"file": rel, "ecosystem": "npm", "scripts": found})
        if manifest.get("name") and not manifest.get("private"):
            self.own.append(
                {"ecosystem": "npm", "name": manifest["name"], "version": manifest.get("version"), "manifest": rel}
            )
        if not has_lock:
            for section in ("dependencies", "optionalDependencies", "peerDependencies"):
                for name, version_range in (manifest.get(section) or {}).items():
                    self.unresolved.append({"ecosystem": "npm", "spec": f"{name}@{version_range}", "source": rel})

    def pyproject(self, rel: str, text: str) -> None:
        """The package, its build system and its dependency specs."""
        manifest = tomllib.loads(text)
        project = manifest.get("project") or {}
        poetry = (manifest.get("tool") or {}).get("poetry") or {}
        name = project.get("name") or poetry.get("name")
        if name:
            self.own.append(
                {
                    "ecosystem": "PyPI",
                    "name": name,
                    "version": project.get("version") or poetry.get("version"),
                    "manifest": rel,
                }
            )
        build_system = manifest.get("build-system") or {}
        if build_system:
            self.hooks.append(
                {
                    "file": rel,
                    "ecosystem": "PyPI",
                    "build_backend": build_system.get("build-backend"),
                    "requires": build_system.get("requires"),
                }
            )
        for spec in project.get("dependencies") or []:
            self.unresolved.append({"ecosystem": "PyPI", "spec": spec, "source": rel})

    def cargo(self, rel: str, text: str) -> None:
        """The crate, unless it is marked publish = false."""
        package = tomllib.loads(text).get("package") or {}
        if package.get("name") and package.get("publish", True) is not False:
            version = package.get("version")
            self.own.append(
                {
                    "ecosystem": "crates.io",
                    "name": package["name"],
                    "version": version if isinstance(version, str) else None,
                    "manifest": rel,
                }
            )

    def build_file(self, rel: str, base: str, text_of: Callable[[], str]) -> None:
        """setup.py, build.rs, binding.gyp or setup.cfg: a hook, and setup.py's package name."""
        self.hooks.append({"file": rel, "kind": base})
        if base == "setup.py":
            match = re.search(r"name\s*=\s*['\"]([A-Za-z0-9_.\-]+)['\"]", text_of())
            if match:
                self.own.append({"ecosystem": "PyPI", "name": match.group(1), "version": None, "manifest": rel})

    def own_packages(self) -> list:
        """Own packages outside test/example directories, deduplicated."""
        seen, unique = set(), []
        for package in self.own:
            key = (package["ecosystem"], package["name"])
            if not TEST_DIR.search(package["manifest"]) and key not in seen:
                seen.add(key)
                unique.append(package)
        return unique


def _parsers(go_direct: set) -> dict:
    return {
        "package-lock.json": parse_package_lock,
        "npm-shrinkwrap.json": parse_package_lock,
        "yarn.lock": parse_yarn_lock,
        "pnpm-lock.yaml": parse_pnpm_lock,
        "poetry.lock": lambda inv, rel, text: parse_toml_packages(inv, rel, text, "PyPI"),
        "uv.lock": lambda inv, rel, text: parse_toml_packages(inv, rel, text, "PyPI"),
        "pdm.lock": lambda inv, rel, text: parse_toml_packages(inv, rel, text, "PyPI"),
        "Pipfile.lock": parse_pipfile_lock,
        "Cargo.lock": lambda inv, rel, text: parse_toml_packages(inv, rel, text, "crates.io"),
        "go.sum": lambda inv, rel, text: parse_go(inv, rel, text, go_direct),
        "Gemfile.lock": parse_gemfile_lock,
        "composer.lock": parse_composer_lock,
        "packages.lock.json": parse_nuget_lock,
        "gradle.lockfile": parse_gradle_lock,
        "pubspec.lock": parse_pubspec_lock,
        "pom.xml": parse_pom,
    }


class _TreeScan:
    """Parses every lockfile and manifest of one source tree."""

    def __init__(self, src: Path, files: list[str]) -> None:
        self.src = src
        self.inv = Inv()
        self.manifests = Manifests(self.inv.unresolved)
        self.npm_lock_dirs = {str(PurePosixPath(rel).parent) for rel in files if PurePosixPath(rel).name in NPM_LOCKS}
        go_direct: set = set()
        for rel in files:
            if PurePosixPath(rel).name == "go.mod":
                go_direct |= go_mod_requires(read_text(src / rel))
        self.parsers = _parsers(go_direct)

    def scan(self, rel: str) -> None:
        """Parse one file if it is a lockfile or manifest."""
        full, path = self.src / rel, PurePosixPath(rel)
        base = path.name
        parser = self.parsers.get(base)
        if parser is None and re.match(r"^requirements.*\.txt$|^constraints.*\.txt$", base):
            parser = parse_requirements
        if parser:
            parser(self.inv, rel, read_text(full, 64 << 20))
            if base != "pom.xml":
                self.inv.lockfiles.append(rel)
        if base == "package.json":
            self.manifests.package_json(rel, read_text(full), str(path.parent) in self.npm_lock_dirs)
        elif base == "pyproject.toml":
            self.manifests.pyproject(rel, read_text(full))
        elif base == "Cargo.toml":
            self.manifests.cargo(rel, read_text(full))
        elif base in ("setup.py", "build.rs", "binding.gyp", "setup.cfg"):
            self.manifests.build_file(rel, base, lambda: read_text(full))


@main_guard
def main() -> None:
    """Parse every lockfile and manifest in the source tree and write data/dependencies.json."""
    run = run_from_argv(__doc__)
    files = list(walk_files(run.src, skip_dirs=SKIP_DIRS)) if run.src.is_dir() else []
    tree = _TreeScan(run.src, files)
    inv, manifests = tree.inv, tree.manifests
    for rel in files:
        try:
            tree.scan(rel)
        except Exception as error:  # noqa: BLE001 - one unparsable file is recorded as a parse error, the rest still scanned
            inv.parse_errors.append(f"{rel}: {type(error).__name__}: {error}"[:300])
    deps = sorted(inv.deps.values(), key=lambda dep: (dep["ecosystem"], dep["name"], dep["version"]))
    own = manifests.own_packages()
    inventory = {
        "lockfiles": inv.lockfiles,
        "dependency_count": len(deps),
        "ecosystems": sorted({dep["ecosystem"] for dep in deps}),
        "dependencies": deps,
        "unresolved_specs": inv.unresolved[:2000],
        "install_script_dependencies": inv.install_script_deps[:500],
        "non_registry_sources": inv.non_registry_sources[:500],
        "own_package_candidates": own,
        "build_and_install_hooks": manifests.hooks[:300],
        "parse_errors": inv.parse_errors,
        "depsdev_systems": DEPSDEV_SYSTEM,
        "notes": "Parsed as text; no package manager was run. Entries with in_test_dir=true come only from "
        "test/example lockfiles.",
    }
    run.write("dependencies.json", inventory)
    log(
        f"dependencies: {len(deps)} resolved from {len(inv.lockfiles)} lockfiles; {len(own)} own packages; "
        f"{len(inv.unresolved)} unresolved specs"
    )


if __name__ == "__main__":
    main()
