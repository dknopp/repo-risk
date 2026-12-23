"""The licenses check: classification, sources, Tool, schema, registry entry and wrapper."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "scripts"))
import licenses  # noqa: E402
from project_fixture import build_project_run, fixture_config, http_error, make_urlopen  # noqa: E402

from repo_risk.checks import PENDING_REVIEW, REGISTRY, Check, run_check  # noqa: E402
from repo_risk.core import Run, all_dependencies  # noqa: E402
from repo_risk.core.validation import validate  # noqa: E402
from repo_risk.licenses import classify, cli, sources  # noqa: E402
from repo_risk.licenses.constants import COMMERCIAL, RANK  # noqa: E402
from repo_risk.tools import SELF_DEFINED_TOOL, Mode, SelfDefinedTool  # noqa: E402

SCHEMA = "data/licenses.schema.json"


class FixtureRunCase(unittest.TestCase):
    """A fresh fixture run directory, with HTTP served by the fixture and no GitHub token."""

    def setUp(self):
        """Build the run directory and patch the network."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        build_project_run(self.root)
        self.run_dir = Run.create(self.root)
        for patcher in (
            mock.patch("urllib.request.urlopen", make_urlopen()),
            mock.patch("repo_risk.core.http.github_token", return_value=None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def check(self) -> dict:
        """Run the check and return the file it wrote, which must validate."""
        run_check(Check.LICENSES, self.run_dir, config=fixture_config())
        report = self.run_dir.read("licenses.json")
        self.assertEqual([issue.line() for issue in validate(report, SCHEMA).issues], [])
        return report


class ClassifyTests(unittest.TestCase):
    """SPDX ids and expressions."""

    def test_ids(self):
        """Single ids, unknown markers and linking exceptions."""
        self.assertEqual(classify.classify_id("(MIT)"), "permissive")
        self.assertEqual(classify.classify_id(""), "unknown")
        self.assertEqual(classify.classify_id("see license in LICENSE"), "unknown")
        self.assertEqual(classify.classify_id("GPL-2.0-only WITH Classpath-exception-2.0"), "weak_copyleft")

    def test_expressions(self):
        """OR picks the least restrictive choice."""
        self.assertEqual(classify.classify_expr("MIT/GPL-3.0-only"), "permissive")
        self.assertEqual(classify.classify_expr("SSPL-1.0"), "source_available")
        self.assertEqual(classify.classify_expr("CC-BY-NC-4.0"), "non_commercial")
        self.assertEqual(classify.classify_expr("Foo-1.0"), "unknown")
        self.assertEqual(set(COMMERCIAL), set(RANK))


class LicenseSourceTests(FixtureRunCase):
    """License files, project signals and deps.dev."""

    def test_license_files(self):
        """Files near the root are found, with at most four detections each."""
        files = {found["path"]: found for found in sources.license_files(self.run_dir.src)}
        self.assertEqual(set(files), {"LICENSE", "vendor/lib/COPYING"})
        self.assertEqual((files["LICENSE"]["detected"], files["LICENSE"]["top_level"]), (["MIT"], True))
        copying = files["vendor/lib/COPYING"]
        self.assertEqual((copying["detected"], copying["top_level"]), (["GPL-3.0"], False))
        signs = "Elastic License\nCommons Clause\nEclipse Public License\nServer Side Public License\nPolyForm\n"
        (self.run_dir.src / "NOTICE").write_text(signs, encoding="utf-8")
        files = {found["path"]: found for found in sources.license_files(self.run_dir.src)}
        self.assertEqual(len(files["NOTICE"]["detected"]), 4)

    def test_project_signals(self):
        """Mixed families and a disagreeing published package."""
        top = [{"detected": ["MIT", "GPL-3.0"]}]
        manifest = [{"package": "fixture", "licenses": ["GPL-3.0-only"]}]
        signals = classify.project_signals(top, manifest, "MIT", "permissive")
        self.assertEqual(len(signals), 2)
        self.assertIn("different families", signals[0])
        self.assertIn("differs in family", signals[1])

    def test_depsdev(self):
        """The batch lookup, and the per-version fallback when it fails."""
        deps = all_dependencies(self.run_dir)
        errors: list = []
        found = sources.depsdev_licenses(deps, 600, errors)
        self.assertEqual(found[("NPM", "left-pad", "1.3.0")], ["WTFPL"])
        self.assertEqual((len(found), errors), (4, []))
        self.assertEqual(len(sources.depsdev_licenses(deps, 2, errors)), 2)
        requested: list[str] = []

        def failing(request: urllib.request.Request, timeout: float | None = None):
            requested.append(request.full_url)
            if request.full_url.endswith("versionbatch"):
                raise http_error(request.full_url, 500)
            return make_urlopen(fail_all=True)(request, timeout)

        with mock.patch("urllib.request.urlopen", failing):
            found = sources.depsdev_licenses(deps, 600, errors)
        self.assertIn("https://api.deps.dev/v3/systems/NPM/packages/%40scope%2Fpkg/versions/1.0.0", requested)
        self.assertEqual(len(found), 4)
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("deps.dev versionbatch"))


class LicensesCheckTests(FixtureRunCase):
    """The licenses check on the fixture."""

    def test_report(self):
        """Project and dependency categories."""
        report = self.check()
        self.assertEqual((report["check"], report["status"], report["tool"]), ("licenses", "ok", SELF_DEFINED_TOOL))
        self.assertEqual((report["project"]["spdx"], report["project"]["category"]), ("MIT", "permissive"))
        self.assertTrue(any("differs in family" in signal for signal in report["project"]["signals"]))
        self.assertEqual(report["not_looked_up"], 1)
        attention = {(row["name"], row["category"]) for row in report["attention"]}
        self.assertIn(("gpl-thing", "strong_copyleft"), attention)
        self.assertEqual(sum(report["dependency_category_counts"].values()), 5)
        self.assertEqual(sum(report["runtime_dependency_category_counts"].values()), 4)
        self.assertEqual(report["category_meaning"], COMMERCIAL)

    def test_license_file_fallback(self):
        """Without a GitHub detection the top-level license file decides."""
        repo = self.run_dir.read("repo.json") | {"license": "NOASSERTION"}
        (self.run_dir.data_dir / "repo.json").write_text(json.dumps(repo), encoding="utf-8")
        self.assertEqual(self.check()["project"]["spdx"], "MIT")

    def test_log_line(self):
        """The command line logs today's message."""
        with (
            mock.patch("repo_risk.checks.load_config", return_value=fixture_config()),
            mock.patch.object(sys, "argv", ["licenses.py", str(self.root)]),
            self.assertLogs("repo-risk", "INFO") as logs,
        ):
            cli.main()
        counts = self.run_dir.read("licenses.json")["dependency_category_counts"]
        self.assertIn(f"INFO:repo-risk:licenses: project MIT (permissive); deps by category {counts}", logs.output)

    def test_broken_sample(self):
        """An unknown category is refused."""
        report = self.check()
        report["project"]["category"] = "free"
        self.assertTrue(validate(report, SCHEMA).issues)


class LicensesRegistryTests(unittest.TestCase):
    """The registry entry."""

    def test_registered(self):
        """A self-defined lite check, pending review."""
        tool = REGISTRY[Check.LICENSES]
        self.assertIsInstance(tool, SelfDefinedTool)
        self.assertEqual((tool.name, tool.mode), ("licenses", Mode.LITE))
        self.assertIsNone(tool.decision)
        self.assertIsNone(tool.license)
        self.assertIn(Check.LICENSES, PENDING_REVIEW)


class LicensesWrapperTests(unittest.TestCase):
    """The scripts/licenses.py entry point."""

    def test_help(self):
        """--help shows the usage and the docstring."""
        completed = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts" / "licenses.py"), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("usage: licenses.py", completed.stdout)
        self.assertIn("Checkpoint B data", completed.stdout)

    def test_reexports(self):
        """tests/test_core.py uses licenses.classify_expr."""
        self.assertIs(licenses.classify_expr, classify.classify_expr)


if __name__ == "__main__":
    unittest.main()
