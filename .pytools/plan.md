# Plan: `dependencies` collector package

## Goal

Replace the single-file `scripts/lockfiles.py` with a `scripts/dependencies/` package. It is
the collector that inventories a project's dependency and project files and writes
`data/dependencies.json`, with the same schema the rest of the scan reads today.

The design makes adding support for a new kind of file small and local. There are two
extension points:

- **Inventory sources** list the dependencies. Today there is one, osv-scanner, which reads
  lockfiles and resolves manifests such as `pom.xml` through deps.dev. A second open-source
  extractor would be one new class. Under the project rule there are still no hand-written
  lockfile parsers.
- **Project-file readers** cover what no tool reports: the packages the project itself
  publishes and its build/install hooks. Each file type is one reader class, registered by
  file name. Supporting Maven's `pom.xml` (groupId:artifactId, exec/antrun plugins) means
  adding one reader function and registering it.

Also, GuardDog leaves lite mode. `scanners.py` stops running a host-installed GuardDog, so
GuardDog runs only in the deep-mode container (`deep_code.py`). Its history of
crafted-package bugs and its Docker-only Windows support make the host the wrong place.

## Data

All of this lives in `dependencies/model.py`:

- `PackageId` (frozen dataclass): `ecosystem`, `name`, `version`. It is the inventory key.
- `Sighting` (frozen dataclass): `source`, `direct`, `dev`, `resolution`. It records one
  place a package was seen.
- `Dependency` (dataclass): `package: PackageId`, `sources`, `direct: bool | None`,
  `dev_only`, `in_test_dir`, `resolution`.
  - `record(sighting)` merges a sighting. A dependency is dev-only or test-only only if
    every sighting is.
  - `to_json()` returns the existing dict shape.
- `NonRegistrySource` (frozen dataclass): `ecosystem`, `name`, `version`, `commit`,
  `source`. It has a `to_json()`.
- `OwnPackage` (frozen dataclass): `ecosystem`, `name`, `version`, `manifest`. It has a
  `to_json()`.
- `BuildHook` (frozen dataclass): `file`, plus `details: dict` (ecosystem, scripts,
  build_backend, requires, kind). `to_json()` returns `{"file": ..., **details}`, which is
  the existing shape.
- `Inventory`: dependencies keyed by `(ecosystem, name, version)`.
  - `add(package: PackageId, sighting: Sighting)`. This replaces today's loose `**flags`.
    During implementation, ruff's too-many-arguments check turned the seven loose
    arguments into these two value objects.
  - `add_non_registry(NonRegistrySource)`.
  - `sorted_deps() -> list[dict]` and `non_registry_sources -> list[dict]`, both JSON-ready.
- `ProjectFacts`: `own: list[OwnPackage]`, `hooks: list[BuildHook]`, `errors: list[str]`.
  - `own_packages()` returns the packages, deduplicated and outside test/example
    directories.
- `SourceRecord`: a plain dict with `status`, `version`, `exit_code`, `raw_output` and
  `extraction_errors`. It is written to the output exactly as now, so no class is needed.
- `TEST_DIR` (regex) and `SKIP_DIRS` (tuple) move to `model.py` as shared constants.

## Modules and layers

This is a command-line collector, so there are three layers. The domain is
`model.py`; the adapters are the osv-scanner source and the readers; the entry point is
`collector.py`.

| Module | Responsibility | Layer |
|---|---|---|
| `dependencies/model.py` | Value objects, `Inventory`, `ProjectFacts`, shared constants | domain |
| `dependencies/sources.py` | `InventorySource` protocol; `OsvScanner`, which runs the pinned osv-scanner over a tree or over given lockfiles and merges its JSON report | adapter (external tool) |
| `dependencies/osv_report.py` | Pure functions turning an osv-scanner JSON report into Inventory entries (`relative_path`, `registry_source`, `add_report`) | adapter (format translation) |
| `dependencies/readers.py` | `ProjectFileReader` callable type, the `READERS` registry and the `@reads(*file_names)` decorator, and one reader function per file type: `read_package_json`, `read_pyproject`, `read_setup_py`, `read_cargo_toml`, `read_build_script` (build.rs, binding.gyp, setup.cfg) | adapter (file formats) |
| `dependencies/project_files.py` | `read_project_files(src, readers)`: walks the tree and dispatches each file to its reader by name; catches parse errors per file | application |
| `dependencies/collector.py` | `collect(run, source, readers)` builds the dependencies.json dict; `main()` handles the command line and wiring | application / entry |
| `dependencies/__init__.py` | Public API: `Inventory`, `OsvScanner`, `READERS`, `read_project_files` | — |
| `dependencies/__main__.py` | Puts `scripts/` on `sys.path` and calls `collector.main()`, so `python -I scripts/dependencies <run>` works like the other collectors | entry |

Other changes:

- `scripts/collect.py`: stage name `lockfiles` becomes `dependencies`. `run_one` runs
  `HERE / name` when that is a package directory, otherwise `HERE / f"{name}.py"`.
- `scripts/resolve.py`: `Inventory` and `OsvScanner(run).scan_lockfiles(...)` come from
  `dependencies`.
- `scripts/scanners.py`: drop `_guarddog`, `_guarddog_ecosystems` and the `guarddog` key.
  The docstring says GuardDog is deep-mode only.
- `config/default-config.json`: drop `scanners.guarddog`.

## Dependencies

- `collector` depends on the `InventorySource` protocol and on a `Mapping[str,
  ProjectFileReader]`, both passed in. Only `main()` builds the concrete `OsvScanner(run)`
  and passes `READERS`, so `main()` is the composition root.
- `OsvScanner` depends on `host_tools` (the pinned binary), `common` (Run, Status,
  load_config) and `osv_report`. It knows nothing about readers.
- Readers depend only on `model` and the standard library (`json`, `tomllib`, `re`). They
  receive the file's text, never a path to open, so they cannot touch anything else on disk.
- `project_files` does the reading (`common.read_text`, `walk_files` with `SKIP_DIRS`) and
  passes text to readers.
- `resolve.py` depends on `dependencies.Inventory` and `dependencies.OsvScanner`.
- The protocols:

  ```python
  class InventorySource(Protocol):
      def scan_tree(self, inventory: Inventory) -> tuple[dict, list[str]]: ...
      def scan_lockfiles(self, inventory: Inventory, rels: Iterable[str], label: str) -> dict: ...

  # a reader gets one file's path (relative to src) and text, and records what it finds
  ProjectFileReader = Callable[[str, str, ProjectFacts], None]
  ```

## Patterns

- **Strategy plus registry** for readers: `READERS: dict[str, ProjectFileReader]` is filled
  by the `@reads("pom.xml")` decorator. Dispatch is a dictionary lookup by file name, which
  replaces today's if/elif chain. Readers are plain functions, the Pythonic form of
  Strategy, because they keep no state. Adding a file type means one function and one
  decorator line, and nothing else changes.
- **Protocol (port and adapter)** for the inventory source: tests use a stub source, and a
  second open-source extractor can be added without touching the collector.
- **Composition root** in `main()`: the only place where concrete classes are built.

Abstract base classes, plugin entry points and factories were rejected: a Protocol and a
dictionary are the simplest things that make adding a file type one class.

## Files

| Action | File | Lines (estimated) |
|---|---|---|
| Create | `scripts/dependencies/__init__.py` | ~15 |
| Create | `scripts/dependencies/__main__.py` | ~10 |
| Create | `scripts/dependencies/model.py` | ~150 |
| Create | `scripts/dependencies/osv_report.py` | ~80 |
| Create | `scripts/dependencies/sources.py` | ~120 |
| Create | `scripts/dependencies/readers.py` | ~170 |
| Create | `scripts/dependencies/project_files.py` | ~40 |
| Create | `scripts/dependencies/collector.py` | ~90 |
| Delete | `scripts/lockfiles.py` | |
| Change | `scripts/collect.py` | |
| Change | `scripts/resolve.py` | |
| Change | `scripts/scanners.py` | |
| Change | `config/default-config.json` | |
| Change | `tests/test_core.py` | moves the lockfile tests out |
| Create | `tests/test_dependencies.py` | |
| Change | `README.md` | |
| Change | `agents/rr-dependencies.md` | |
| Change | `agents/rr-code-malware.md` | if it names scanners.json GuardDog |
| Change | `docs/checks-review.md` | |

Every module stays well under the 600-line limit.

## Tests

The tests go in `tests/test_dependencies.py`.

- **Model:**
  - `Inventory.add` merges sightings: dev-only and test-only only when every sighting is,
    `direct` sticks once true, and the first `resolution` wins.
  - `to_json` keeps the existing shape.
- **osv_report:**
  - A canned osv-scanner report gives relative sources, dev flags and test-dir flags.
  - GIT and non-public-registry purls become non-registry sources.
  - `resolution` is `lockfile` or `deps.dev`.
- **Readers:** one test per reader, with sample text:
  - npm: lifecycle hooks, and private packages are not own packages.
  - pyproject: PEP 621 and poetry names, and the build backend becomes a hook.
  - Cargo: `publish = false` is excluded.
  - setup.py: the name is read by regex, never run.
  - Build scripts: recorded as hooks.
- **Registry:**
  - Every registered name maps to its reader, and registering a duplicate name raises.
  - Passing a registry with a stub reader for a new file name makes `read_project_files`
    call it. This is the "new file type is one function" guarantee.
- **project_files:** a malformed `package.json` becomes a recorded error, not a crash, and
  files under `node_modules` are skipped.
- **collector:**
  - `collect()` with a stub `InventorySource` writes every schema key.
  - A source with status `not_installed` gives an empty inventory and keeps that status.
- **Integration,** skipped unless the pinned osv-scanner is installed: a real run proves
  a project's `osv-scanner.toml` and `.gitignore` cannot hide a dependency. It runs through
  `python -I scripts/dependencies <run>`, which also checks the package entry point.
- **scanners.py:** the output has no `guarddog` key.

No network is used: osv-scanner is only exercised in the skipped-unless-installed test,
which reads a local lockfile.

## Reference check

- **`design-principles.md`**
  - High cohesion: the module split already separates the domain model, the osv-scanner
    adapter, the report translation, the readers and the entry point.
  - "Do not include `__init__` in Protocols": `InventorySource` lists only the two methods
    the collector and the resolver call.
  - Separate creation from use: confirmed `main()` as the only composition root, and
    `collect()` and `read_project_files()` take the source and the registry as parameters.
  - Changed the plan: readers became plain functions (a Callable abstraction) instead of
    classes, because they hold no state.
- **`code-quality.md`**
  - Rule "no flags as parameters": `Inventory.add(dev=...)` and `direct=...` are data about a
    sighting, not switches between behaviours, so they stay.
  - Today's `Manifests.build_file` did branch on `base == "setup.py"`, so setup.py gets its
    own reader.
  - Rule "no god classes": today's `Manifests` mixes five formats with the dedup logic, and it
    is split into readers plus `ProjectFacts`.
  - Rule "no bare primitives": ecosystem names stay strings on purpose. They are
    osv-scanner's and deps.dev's identifiers passed through to the JSON, and an enum would
    have to mirror an external list.
- **`patterns/registry.md`**
  - Changed the plan: it uses the Pythonic dict-of-callables form, not a registry class with
    factory objects.
  - `@reads` raises on a duplicate file name, so two readers cannot silently replace each
    other.
- **`project-organization.md`** (generic package names): `dependencies` names the domain.
  No `utils` or `helpers` modules.
- **Trade-off accepted:** `READERS` is a module-level registry (global state) filled at
  import time. The collector still receives it as a parameter, so tests pass their own
  dictionary.
- **Trade-off accepted:** `collect.py` learns to run a package directory, which is the
  smallest change that keeps "one collector name = one runnable thing".
