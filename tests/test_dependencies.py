"""Tests for the dependencies collector: inventory model, osv-scanner report, project-file readers."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from repo_risk.core import Run, Status, load_config
from repo_risk.resources.context import ValidationContext
from repo_risk.resources.validators import validate_osv_scanner
from repo_risk.source import scanners
from repo_risk.supply_chain.dependencies import (
    READERS,
    Inventory,
    PackageId,
    ProjectFacts,
    Sighting,
    read_project_files,
    reads,
)
from repo_risk.supply_chain.dependencies.collector import collect
from repo_risk.supply_chain.dependencies.model import BuildHook
from repo_risk.supply_chain.dependencies.osv_report import add_report, relative_path
from repo_risk.supply_chain.dependencies.readers import (
    read_build_script,
    read_cargo_toml,
    read_package_json,
    read_pyproject,
    read_setup_py,
)
from repo_risk.tools.host_tools import asset

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"

OSV_REPORT = {
    "results": [
        {
            "source": {"path": "/ABS/run/src/package-lock.json", "type": "lockfile"},
            "packages": [
                {"package": {"name": "a", "version": "1.0.0", "ecosystem": "npm", "purl": "pkg:npm/a@1.0.0"}},
                {
                    "package": {"name": "b", "version": "2.0.0", "ecosystem": "npm", "purl": "pkg:npm/b@2.0.0"},
                    "dependency_groups": ["dev"],
                },
                {
                    "package": {
                        "name": "https://github.com/x/c",
                        "version": "3.0.0",
                        "ecosystem": "GIT",
                        "purl": "pkg:git/c@3.0.0",
                        "commit": "abc",
                    }
                },
                {
                    "package": {
                        "name": "d",
                        "version": "4.0.0",
                        "ecosystem": "npm",
                        "purl": "pkg:npm/d@4.0.0?source=PRIVATE_REGISTRY",
                    }
                },
            ],
        },
        {
            "source": {"path": "/ABS/run/src/tests/fixtures/requirements.txt", "type": "lockfile"},
            "packages": [{"package": {"name": "evil", "version": "1.0", "ecosystem": "PyPI"}}],
        },
        {
            "source": {"path": "/ABS/run/src/requirements.txt", "type": "unknown"},
            "packages": [{"package": {"name": "idna", "version": "3.9.0", "ecosystem": "PyPI"}}],
        },
    ]
}

LOCK_WITH_HIDDEN_PACKAGE = {
    "name": "app",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
        "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/x.tgz"},
    },
}


class StubSource:
    """An InventorySource that reports a canned osv-scanner result."""

    name = "osv-scanner"

    def __init__(self, record: dict, report: dict | None = None) -> None:
        self.record, self.report = record, report

    def scan_tree(self, inventory: Inventory) -> tuple[dict, list[str]]:
        """Merge the canned report, if any."""
        lockfiles = add_report(inventory, self.report, Path("/ABS/run/src")) if self.report else []
        return dict(self.record), lockfiles

    def scan_lockfiles(self, inventory: Inventory, rels: list[str], label: str) -> dict:
        """Not used by the collector."""
        raise NotImplementedError(f"{inventory}{rels}{label}")


class InventoryTests(unittest.TestCase):
    """Sightings of one package merge into one record."""

    def test_merge_flags(self):
        """Dev-only and test-only need every sighting; direct sticks; the first resolution wins."""
        inventory = Inventory()
        package = PackageId("npm", "a", "1.0.0")
        inventory.add(package, Sighting("tests/package-lock.json", dev=True, resolution="lockfile"))
        inventory.add(package, Sighting("package-lock.json", direct=True, dev=True, resolution="deps.dev"))
        inventory.add(PackageId("npm", "", "1.0"), Sighting("package-lock.json"))
        [record] = inventory.sorted_deps()
        self.assertEqual(record["sources"], ["tests/package-lock.json", "package-lock.json"])
        self.assertTrue(record["direct"])
        self.assertTrue(record["dev_only"])
        self.assertFalse(record["in_test_dir"])
        self.assertEqual(record["resolution"], "lockfile")

    def test_record_shape(self):
        """The record keeps the schema the rest of the scan reads."""
        inventory = Inventory()
        inventory.add(PackageId("PyPI", "idna", "3.9"), Sighting("requirements.txt"))
        self.assertEqual(
            inventory.sorted_deps(),
            [
                {
                    "ecosystem": "PyPI",
                    "name": "idna",
                    "version": "3.9",
                    "sources": ["requirements.txt"],
                    "direct": None,
                    "dev_only": False,
                    "in_test_dir": False,
                }
            ],
        )


class OsvReportTests(unittest.TestCase):
    """osv-scanner's JSON becomes inventory entries."""

    def test_report_merge(self):
        """Sources become relative, dev and test-only flags are kept, git and private packages are non-registry."""
        inventory = Inventory()
        found = add_report(inventory, OSV_REPORT, Path("C:/ABS/run/src"))
        self.assertEqual(found, ["package-lock.json", "tests/fixtures/requirements.txt"])
        deps = {dep["name"]: dep for dep in inventory.sorted_deps()}
        self.assertEqual(set(deps), {"a", "b", "evil", "idna"})
        self.assertFalse(deps["a"]["dev_only"])
        self.assertTrue(deps["b"]["dev_only"])
        self.assertTrue(deps["evil"]["in_test_dir"])
        self.assertEqual(deps["a"]["resolution"], "lockfile")
        self.assertEqual(deps["idna"]["resolution"], "deps.dev")
        self.assertIsNone(deps["a"]["direct"])
        non_registry = [source["name"] for source in inventory.non_registry_sources]
        self.assertEqual(non_registry, ["https://github.com/x/c", "d"])

    def test_relative_path(self):
        """Absolute paths, with or without a drive or backslashes, become relative to the root."""
        root = Path("C:/run/src")
        self.assertEqual(relative_path("/run/src/a/package-lock.json", root), "a/package-lock.json")
        self.assertEqual(relative_path("C:\\run\\src\\uv.lock", root), "uv.lock")
        self.assertEqual(relative_path("/elsewhere/x.lock", root), "/elsewhere/x.lock")


class ReaderTests(unittest.TestCase):
    """Each project-file reader records the project's own packages and build hooks."""

    def setUp(self):
        """Fresh facts for each test."""
        self.facts = ProjectFacts()

    def test_package_json(self):
        """Lifecycle scripts are hooks; a private package is not an own package."""
        manifest = {"name": "app", "version": "1.0.0", "scripts": {"postinstall": "node x.js", "test": "jest"}}
        read_package_json("package.json", json.dumps(manifest), self.facts)
        read_package_json("web/package.json", json.dumps({"name": "web", "private": True}), self.facts)
        self.assertEqual([package["name"] for package in self.facts.own_packages()], ["app"])
        expected_hook = {"file": "package.json", "ecosystem": "npm", "scripts": {"postinstall": "node x.js"}}
        self.assertEqual(self.facts.hook_records(), [expected_hook])

    def test_pyproject(self):
        """PEP 621 and Poetry names; the build system is a hook."""
        read_pyproject(
            "pyproject.toml",
            '[project]\nname = "lib"\nversion = "2.0"\n[build-system]\nrequires = ["hatchling"]\n'
            'build-backend = "hatchling.build"\n',
            self.facts,
        )
        read_pyproject("poetry/pyproject.toml", '[tool.poetry]\nname = "old"\nversion = "0.1"\n', self.facts)
        self.assertEqual([package["name"] for package in self.facts.own_packages()], ["lib", "old"])
        self.assertEqual(self.facts.hook_records()[0]["build_backend"], "hatchling.build")

    def test_setup_py_is_read_not_run(self):
        """setup.py is a hook; a literal name is read by pattern."""
        read_setup_py("setup.py", "import os\nos.system('boom')\nsetup(name='pkg')\n", self.facts)
        self.assertEqual(self.facts.own_packages()[0]["name"], "pkg")
        self.assertEqual(self.facts.hook_records(), [{"file": "setup.py", "kind": "setup.py"}])

    def test_cargo_toml(self):
        """A crate marked publish = false is not an own package; a workspace version is not a string."""
        read_cargo_toml("Cargo.toml", '[package]\nname = "tool"\nversion.workspace = true\n', self.facts)
        read_cargo_toml("x/Cargo.toml", '[package]\nname = "internal"\npublish = false\n', self.facts)
        expected = {"ecosystem": "crates.io", "name": "tool", "version": None, "manifest": "Cargo.toml"}
        self.assertEqual(self.facts.own_packages(), [expected])

    def test_build_scripts(self):
        """build.rs and binding.gyp are recorded as hooks."""
        read_build_script("native/build.rs", "", self.facts)
        self.assertEqual(self.facts.hook_records(), [{"file": "native/build.rs", "kind": "build.rs"}])

    def test_own_packages_skip_tests_and_duplicates(self):
        """Packages from test/example manifests and repeated names are dropped."""
        read_package_json("examples/demo/package.json", json.dumps({"name": "demo"}), self.facts)
        read_package_json("package.json", json.dumps({"name": "app"}), self.facts)
        read_package_json("dist/package.json", json.dumps({"name": "app"}), self.facts)
        self.assertEqual([package["manifest"] for package in self.facts.own_packages()], ["package.json"])


class RegistryTests(unittest.TestCase):
    """Readers are found by file name; a new file type is one registered function."""

    def setUp(self):
        """A source tree in a temporary directory."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src = Path(self.temp_dir.name)

    def tearDown(self):
        """Remove the source tree."""
        self.temp_dir.cleanup()

    def test_registered_names(self):
        """Every shipped file type has its reader."""
        self.assertEqual(
            set(READERS),
            {"package.json", "pyproject.toml", "setup.py", "Cargo.toml", "build.rs", "binding.gyp", "setup.cfg"},
        )
        self.assertIs(READERS["setup.cfg"], read_build_script)

    def test_duplicate_name_is_refused(self):
        """Two readers cannot claim the same file name."""
        with self.assertRaises(ValueError):
            reads("package.json")(read_build_script)

    def test_new_file_type_needs_only_a_reader(self):
        """A reader for a new file name is called for every such file outside skipped directories."""
        (self.src / "pom.xml").write_text("<project/>", encoding="utf-8")
        (self.src / "node_modules" / "x").mkdir(parents=True)
        (self.src / "node_modules" / "x" / "pom.xml").write_text("<project/>", encoding="utf-8")
        seen = []

        def read_pom(rel: str, text: str, facts: ProjectFacts) -> None:
            seen.append((rel, text))
            facts.hooks.append(BuildHook(rel, {"kind": "maven"}))

        facts = read_project_files(self.src, {**READERS, "pom.xml": read_pom})
        self.assertEqual(seen, [("pom.xml", "<project/>")])
        self.assertEqual(facts.hook_records(), [{"file": "pom.xml", "kind": "maven"}])

    def test_malformed_file_is_an_error_not_a_crash(self):
        """A file its reader cannot parse is recorded and the walk goes on."""
        (self.src / "package.json").write_text("{not json", encoding="utf-8")
        (self.src / "Cargo.toml").write_text('[package]\nname = "ok"\n', encoding="utf-8")
        facts = read_project_files(self.src, READERS)
        self.assertEqual(len(facts.errors), 1)
        self.assertTrue(facts.errors[0].startswith("package.json: JSONDecodeError"))
        self.assertEqual(facts.own_packages()[0]["name"], "ok")


class CollectorTests(unittest.TestCase):
    """The collector writes the dependencies.json schema whatever the source reports."""

    KEYS = {
        "engine",
        "osv_scanner",
        "lockfiles",
        "dependency_count",
        "ecosystems",
        "dependencies",
        "non_registry_sources",
        "own_package_candidates",
        "build_and_install_hooks",
        "parse_errors",
        "depsdev_systems",
        "notes",
    }

    def setUp(self):
        """A run directory with a small source tree."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.run = Run.create(self.temp_dir.name)
        self.run.src.mkdir(parents=True)
        (self.run.src / "package.json").write_text(json.dumps({"name": "app"}), encoding="utf-8")

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    def test_document(self):
        """Inventory, lockfiles, own packages and extraction errors all reach the document."""
        record = {"status": Status.OK, "extraction_errors": ["Error during extraction: x"]}
        document = collect(self.run, StubSource(record, OSV_REPORT), READERS)
        self.assertEqual(set(document), self.KEYS)
        self.assertEqual(document["dependency_count"], 4)
        self.assertEqual(document["ecosystems"], ["PyPI", "npm"])
        self.assertEqual(document["own_package_candidates"][0]["name"], "app")
        self.assertEqual(document["parse_errors"], ["Error during extraction: x"])

    def test_missing_tool_is_not_clean(self):
        """Without osv-scanner the status says so and the inventory is empty, never silently clean."""
        record = {"status": Status.NOT_INSTALLED, "error": "no pinned build"}
        document = collect(self.run, StubSource(record), READERS)
        self.assertEqual(document["osv_scanner"]["status"], Status.NOT_INSTALLED)
        self.assertEqual(document["dependencies"], [])
        self.assertEqual(set(document), self.KEYS)


class ScannersTests(unittest.TestCase):
    """GuardDog runs only in the deep-mode container, never on the host."""

    def test_no_host_guarddog(self):
        """The host scanners collector has no GuardDog run."""
        self.assertFalse(hasattr(scanners, "_guarddog"))
        self.assertNotIn("guarddog", load_config()["scanners"])


OSV_SCANNER_INSTALLED = asset("osv-scanner").is_verified()


@unittest.skipUnless(OSV_SCANNER_INSTALLED, "osv-scanner is not installed (host_tools.py install)")
class OsvScannerIntegrationTests(unittest.TestCase):
    """The real pinned osv-scanner, run through the collector's entry point."""

    def test_project_cannot_hide_dependencies(self):
        """A project's osv-scanner.toml and .gitignore can neither drop a package nor hide its lockfile."""
        with tempfile.TemporaryDirectory() as temp_dir:
            run = Run.create(temp_dir)
            run.src.mkdir(parents=True)
            (run.src / "package-lock.json").write_text(json.dumps(LOCK_WITH_HIDDEN_PACKAGE), encoding="utf-8")
            (run.src / "osv-scanner.toml").write_text(
                '[[PackageOverrides]]\nname = "left-pad"\necosystem = "npm"\nignore = true\n', encoding="utf-8"
            )
            (run.src / ".gitignore").write_text("package-lock.json\n", encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, "-I", str(SCRIPTS / "dependencies"), str(run.root)],
                capture_output=True,
                timeout=600,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = run.read("dependencies.json")
            context = ValidationContext.build(run.root, "lite", config={"history": {"max_diff_kb": 1}})
            reports = sorted((run.data_dir / "scanner_raw").glob("osv-scanner-*.json"))
            self.assertTrue(reports)
            for report in reports:
                rel = report.relative_to(run.root).as_posix()
                checked = validate_osv_scanner(report, rel, context.caps["osv_raw"], context)
                self.assertNotEqual(checked.status, "invalid", checked.errors)
        self.assertEqual(document["osv_scanner"]["status"], Status.OK, document["osv_scanner"])
        self.assertEqual(document["lockfiles"], ["package-lock.json"])
        self.assertEqual([dep["name"] for dep in document["dependencies"]], ["left-pad"])
        self.assertEqual((document["check"], document["tool"]), ("dependencies", "osv-scanner"))
        self.assertIn("data/scanner_raw/osv-scanner-source.json", document["artifacts"])
        self.assertEqual(document["own_package_candidates"], [])
