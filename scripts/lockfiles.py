"""Build a dependency inventory from lockfiles and manifests by parsing them as text.

Never runs a package manager, resolver or build tool. If a project has no lockfile,
its dependencies are recorded as unresolved ranges, and the dependency graph is later
taken from deps.dev (which resolves published versions server-side).

Usage: python -I lockfiles.py <run_dir>
"""
from __future__ import annotations

import json
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, log, main_guard, read_text, run_from_argv, walk_files  # noqa: E402

TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|examples?|samples?|docs?)/", re.I)
DEPSDEV_SYSTEM = {"npm": "NPM", "PyPI": "PYPI", "crates.io": "CARGO", "Go": "GO", "Maven": "MAVEN",
                  "NuGet": "NUGET", "RubyGems": "RUBYGEMS"}


class Inv:
    def __init__(self):
        self.deps: dict = {}
        self.unresolved: list = []
        self.lockfiles: list = []
        self.install_script_deps: list = []
        self.non_registry_sources: list = []
        self.parse_errors: list = []

    def add(self, eco: str, name: str, version: str, src: str, *, direct: bool | None = None, dev: bool | None = None, **extra):
        if not name or not version:
            return
        version = version.strip().strip('"').strip("'")
        if eco in ("Go", "Packagist") and version.startswith("v"):
            version = version[1:]
        key = (eco, name, version)
        d = self.deps.get(key)
        if not d:
            d = self.deps[key] = {"ecosystem": eco, "name": name, "version": version, "sources": [],
                                  "direct": False, "dev_only": True, "in_test_dir": True}
        if src not in d["sources"]:
            d["sources"].append(src)
        if direct:
            d["direct"] = True
        if dev is False or dev is None:
            d["dev_only"] = False
        if not TEST_DIR.search(src):
            d["in_test_dir"] = False
        for k, v in extra.items():
            if v:
                d[k] = v


def _split_spec(spec: str) -> str:
    spec = spec.strip().strip('"').strip("'")
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def parse_package_lock(inv: Inv, rel: str, text: str) -> None:
    j = json.loads(text)
    root = (j.get("packages") or {}).get("", {})
    direct = set((root.get("dependencies") or {}).keys()) | set((root.get("devDependencies") or {}).keys())
    if "packages" in j:
        for path, p in j["packages"].items():
            if not path or p.get("link"):
                continue
            name = p.get("name") or path.split("node_modules/")[-1]
            ver = p.get("version")
            inv.add("npm", name, ver, rel, direct=name in direct and path == f"node_modules/{name}", dev=p.get("dev", False),
                    has_install_script=p.get("hasInstallScript"))
            if p.get("hasInstallScript"):
                inv.install_script_deps.append({"ecosystem": "npm", "name": name, "version": ver, "source": rel})
            res = p.get("resolved") or ""
            if res and not res.startswith(("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")):
                inv.non_registry_sources.append({"name": name, "version": ver, "resolved": res[:300], "source": rel})
    else:
        def walk(deps: dict, top: bool):
            for name, p in (deps or {}).items():
                inv.add("npm", name, p.get("version"), rel, direct=top, dev=p.get("dev", False))
                res = p.get("resolved") or ""
                if res and not res.startswith(("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")):
                    inv.non_registry_sources.append({"name": name, "version": p.get("version"), "resolved": res[:300], "source": rel})
                walk(p.get("dependencies"), False)
        walk(j.get("dependencies"), True)


def parse_yarn_lock(inv: Inv, rel: str, text: str) -> None:
    name = None
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            first = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            if first.startswith("__metadata"):
                name = None
                continue
            nm = _split_spec(first)
            nm = re.sub(r"@(npm|patch|workspace|portal|link|file)$", "", nm)
            name = nm.split("@npm:")[0]
            if "@workspace:" in first or "@portal:" in first or "@link:" in first:
                name = None
            continue
        m = re.match(r'^\s{2}version:?\s+"?([^"\s]+)"?', line)
        if m and name:
            inv.add("npm", name, m.group(1), rel)
        m = re.match(r'^\s{2}resolved:?\s+"?([^"\s]+)"?', line)
        if m and name and not m.group(1).startswith(("https://registry.yarnpkg.com/", "https://registry.npmjs.org/")):
            inv.non_registry_sources.append({"name": name, "resolved": m.group(1)[:300], "source": rel})


PNPM_KEY = re.compile(r"^\s{2}['\"]?/?((?:@[^/@\s'\"]+/)?[^/@\s'\"(]+)[@/](\d[^:'\"(\s]*)")


def parse_pnpm_lock(inv: Inv, rel: str, text: str) -> None:
    section = None
    for line in text.splitlines():
        if re.match(r"^\S", line):
            section = line.split(":")[0].strip()
            continue
        if section in ("packages", "snapshots"):
            m = PNPM_KEY.match(line)
            if m:
                inv.add("npm", m.group(1), m.group(2), rel)


def parse_toml_packages(inv: Inv, rel: str, text: str, eco: str) -> None:
    if tomllib is None:
        inv.parse_errors.append(f"{rel}: tomllib unavailable")
        return
    j = tomllib.loads(text)
    for p in j.get("package", []):
        name, ver = p.get("name"), p.get("version")
        src = p.get("source")
        if eco == "crates.io":
            if not src:            # workspace member, not a dependency
                continue
            if not str(src).startswith("registry+"):
                inv.non_registry_sources.append({"name": name, "version": ver, "resolved": str(src)[:300], "source": rel})
        if eco == "PyPI" and isinstance(src, dict) and (src.get("editable") or src.get("virtual")):
            continue
        if eco == "PyPI" and isinstance(src, dict) and (src.get("git") or src.get("url") or src.get("path")):
            inv.non_registry_sources.append({"name": name, "version": ver, "resolved": json.dumps(src)[:300], "source": rel})
        inv.add(eco, name, ver, rel, dev=(p.get("category") == "dev") if "category" in p else None)


def parse_requirements(inv: Inv, rel: str, text: str) -> None:
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            if line.startswith(("-e", "--editable")) or "git+" in line:
                inv.non_registry_sources.append({"resolved": line[:300], "source": rel})
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*===?\s*([A-Za-z0-9_.+!\-]+)", line)
        if m:
            inv.add("PyPI", re.sub(r"\[.*\]", "", m.group(1)), m.group(2), rel, direct=True)
        elif re.match(r"^[A-Za-z0-9_.\-]+", line):
            inv.unresolved.append({"ecosystem": "PyPI", "spec": line[:200], "source": rel})


def parse_pipfile_lock(inv: Inv, rel: str, text: str) -> None:
    j = json.loads(text)
    for sect, dev in (("default", False), ("develop", True)):
        for name, p in (j.get(sect) or {}).items():
            v = (p.get("version") or "").lstrip("=")
            if v:
                inv.add("PyPI", name, v, rel, dev=dev)


def parse_go(inv: Inv, rel: str, text: str, direct: set) -> None:
    seen = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not parts[1].endswith("/go.mod"):
            key = (parts[0], parts[1])
            if key not in seen:
                seen.add(key)
                inv.add("Go", parts[0], parts[1].replace("+incompatible", ""), rel, direct=parts[0] in direct)


def go_mod_requires(text: str) -> set:
    req, block = set(), False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        if block or s.startswith("require "):
            parts = s.replace("require ", "").split()
            if parts and "// indirect" not in s:
                req.add(parts[0])
    return req


def parse_gemfile_lock(inv: Inv, rel: str, text: str) -> None:
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
        if in_specs and m:
            inv.add("RubyGems", m.group(1), m.group(2).split("-")[0], rel)


def parse_composer_lock(inv: Inv, rel: str, text: str) -> None:
    j = json.loads(text)
    for sect, dev in (("packages", False), ("packages-dev", True)):
        for p in j.get(sect) or []:
            inv.add("Packagist", p.get("name"), p.get("version"), rel, dev=dev)


def parse_nuget_lock(inv: Inv, rel: str, text: str) -> None:
    j = json.loads(text)
    for _fw, deps in (j.get("dependencies") or {}).items():
        for name, p in deps.items():
            if p.get("type") != "Project":
                inv.add("NuGet", name, p.get("resolved"), rel, direct=p.get("type") == "Direct")


def parse_gradle_lock(inv: Inv, rel: str, text: str) -> None:
    for line in text.splitlines():
        m = re.match(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)=", line)
        if m:
            inv.add("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel)


def parse_pom(inv: Inv, rel: str, text: str) -> None:
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        blk = m.group(1)
        g = re.search(r"<groupId>\s*([^<]+)</groupId>", blk)
        a = re.search(r"<artifactId>\s*([^<]+)</artifactId>", blk)
        v = re.search(r"<version>\s*([^<]+)</version>", blk)
        if g and a:
            if v and "${" not in v.group(1):
                inv.add("Maven", f"{g.group(1).strip()}:{a.group(1).strip()}", v.group(1).strip(), rel, direct=True)
            else:
                inv.unresolved.append({"ecosystem": "Maven", "spec": f"{g.group(1).strip()}:{a.group(1).strip()}", "source": rel})


def parse_pubspec_lock(inv: Inv, rel: str, text: str) -> None:
    name = None
    for line in text.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_]+):\s*$", line)
        if m:
            name = m.group(1)
        m = re.match(r'^    version: "?([^"\s]+)"?', line)
        if m and name:
            inv.add("Pub", name, m.group(1), rel)


# --------------------------------------------------------------------------- manifests / own packages

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")


def manifest_package_json(rel: str, text: str, own: list, hooks: list, unresolved: list, has_lock: bool) -> None:
    j = json.loads(text)
    scripts = j.get("scripts") or {}
    found = {k: scripts[k] for k in LIFECYCLE if k in scripts}
    if found:
        hooks.append({"file": rel, "ecosystem": "npm", "scripts": found})
    if j.get("name") and not j.get("private"):
        own.append({"ecosystem": "npm", "name": j["name"], "version": j.get("version"), "manifest": rel})
    if not has_lock:
        for sect in ("dependencies", "optionalDependencies", "peerDependencies"):
            for n, r in (j.get(sect) or {}).items():
                unresolved.append({"ecosystem": "npm", "spec": f"{n}@{r}", "source": rel})


def manifest_pyproject(rel: str, text: str, own: list, hooks: list, unresolved: list) -> None:
    if tomllib is None:
        return
    j = tomllib.loads(text)
    proj = j.get("project") or {}
    poetry = (j.get("tool") or {}).get("poetry") or {}
    name = proj.get("name") or poetry.get("name")
    if name:
        own.append({"ecosystem": "PyPI", "name": name, "version": proj.get("version") or poetry.get("version"), "manifest": rel})
    bs = j.get("build-system") or {}
    if bs:
        hooks.append({"file": rel, "ecosystem": "PyPI", "build_backend": bs.get("build-backend"), "requires": bs.get("requires")})
    for spec in proj.get("dependencies") or []:
        unresolved.append({"ecosystem": "PyPI", "spec": spec, "source": rel})


def manifest_cargo(rel: str, text: str, own: list) -> None:
    if tomllib is None:
        return
    j = tomllib.loads(text)
    p = j.get("package") or {}
    if p.get("name") and p.get("publish", True) is not False:
        v = p.get("version")
        own.append({"ecosystem": "crates.io", "name": p["name"], "version": v if isinstance(v, str) else None, "manifest": rel})


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    inv = Inv()
    own, hooks = [], []
    files = list(walk_files(run.src, skip_dirs={".git", "node_modules", "vendor", "bower_components", ".venv", "venv"})) \
        if os.path.isdir(run.src) else []
    dirs_with_npm_lock = {os.path.dirname(f) for f in files if os.path.basename(f) in
                          ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")}
    go_direct: set = set()
    for rel in files:
        if os.path.basename(rel) == "go.mod":
            go_direct |= go_mod_requires(read_text(os.path.join(run.src, rel)))

    parsers = {
        "package-lock.json": parse_package_lock, "npm-shrinkwrap.json": parse_package_lock,
        "yarn.lock": parse_yarn_lock, "pnpm-lock.yaml": parse_pnpm_lock,
        "poetry.lock": lambda i, r, t: parse_toml_packages(i, r, t, "PyPI"),
        "uv.lock": lambda i, r, t: parse_toml_packages(i, r, t, "PyPI"),
        "pdm.lock": lambda i, r, t: parse_toml_packages(i, r, t, "PyPI"),
        "Pipfile.lock": parse_pipfile_lock,
        "Cargo.lock": lambda i, r, t: parse_toml_packages(i, r, t, "crates.io"),
        "go.sum": lambda i, r, t: parse_go(i, r, t, go_direct),
        "Gemfile.lock": parse_gemfile_lock, "composer.lock": parse_composer_lock,
        "packages.lock.json": parse_nuget_lock, "gradle.lockfile": parse_gradle_lock,
        "pubspec.lock": parse_pubspec_lock, "pom.xml": parse_pom,
    }
    for rel in files:
        base = os.path.basename(rel)
        full = os.path.join(run.src, rel)
        fn = parsers.get(base)
        if fn is None and re.match(r"^requirements.*\.txt$|^constraints.*\.txt$", base):
            fn = parse_requirements
        try:
            if fn:
                fn(inv, rel, read_text(full, 64 << 20))
                if base != "pom.xml":
                    inv.lockfiles.append(rel)
            if base == "package.json":
                manifest_package_json(rel, read_text(full), own, hooks, inv.unresolved,
                                      os.path.dirname(rel) in dirs_with_npm_lock)
            elif base == "pyproject.toml":
                manifest_pyproject(rel, read_text(full), own, hooks, inv.unresolved)
            elif base == "Cargo.toml":
                manifest_cargo(rel, read_text(full), own)
            elif base in ("setup.py", "build.rs", "binding.gyp", "setup.cfg"):
                hooks.append({"file": rel, "kind": base})
                if base == "setup.py":
                    m = re.search(r"name\s*=\s*['\"]([A-Za-z0-9_.\-]+)['\"]", read_text(full))
                    if m:
                        own.append({"ecosystem": "PyPI", "name": m.group(1), "version": None, "manifest": rel})
        except Exception as e:  # noqa: BLE001
            inv.parse_errors.append(f"{rel}: {type(e).__name__}: {e}"[:300])

    deps = sorted(inv.deps.values(), key=lambda d: (d["ecosystem"], d["name"], d["version"]))
    # own packages outside test/example dirs, deduped
    seen, own_clean = set(), []
    for o in own:
        if TEST_DIR.search(o["manifest"]):
            continue
        k = (o["ecosystem"], o["name"])
        if k not in seen:
            seen.add(k)
            own_clean.append(o)
    out = {
        "lockfiles": inv.lockfiles,
        "dependency_count": len(deps),
        "ecosystems": sorted({d["ecosystem"] for d in deps}),
        "dependencies": deps,
        "unresolved_specs": inv.unresolved[:2000],
        "install_script_dependencies": inv.install_script_deps[:500],
        "non_registry_sources": inv.non_registry_sources[:500],
        "own_package_candidates": own_clean,
        "build_and_install_hooks": hooks[:300],
        "parse_errors": inv.parse_errors,
        "depsdev_systems": DEPSDEV_SYSTEM,
        "notes": "Parsed as text; no package manager was run. Entries with in_test_dir=true come only from test/example lockfiles.",
    }
    run.write("dependencies.json", out)
    log(f"dependencies: {len(deps)} resolved from {len(inv.lockfiles)} lockfiles; {len(own_clean)} own packages; "
        f"{len(inv.unresolved)} unresolved specs")


if __name__ == "__main__":
    main()
