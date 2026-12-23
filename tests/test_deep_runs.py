"""Deep mode end to end with a fake sandbox (no engine, no network), against the pre-migration output."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest import mock

import deep_fakes

from repo_risk.checks import DEEP_STEPS, Check, run_check
from repo_risk.core import PLUGIN_ROOT
from repo_risk.core.validation import is_invalid_record, validate
from repo_risk.deep.sandbox.runner import Sandbox

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "deep"


def golden(name: str) -> dict:
    """A golden output recorded from the pre-migration scripts."""
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def engine_patches(engine: dict) -> dict[str, Any]:
    """The engine, network and osv-scanner calls the deep-mode code makes, patched out."""
    return {
        "repo_risk.deep.scan.collector.detect_engine": lambda *_args, **_kwargs: engine,
        "repo_risk.deep.scan.history.gh_paged": lambda *_args, **_kwargs: [],
        "repo_risk.deep.scan.history.http_request": lambda *_args, **_kwargs: None,
        "repo_risk.deep.scan.context.http_request": lambda *_args, **_kwargs: None,
        "repo_risk.deep.resolve.resolver.detect_engine": lambda *_args, **_kwargs: engine,
        "repo_risk.deep.resolve.resolver.OsvScanner.scan_lockfiles": lambda *_args, **_kwargs: dict(
            deep_fakes.FAKE_OSV
        ),
    }


class DeepRunCase(unittest.TestCase):
    """A fixture run directory, removed afterwards."""

    def setUp(self):
        """Create the fixture run."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.run = deep_fakes.make_fixture_run(self.temp_dir / "run")

    def tearDown(self):
        """Remove the fixture run."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def run_deep(
        self,
        engine: dict | None = None,
        tools: dict[str, str] | None = None,
        outcome: str = "ok",
        extra: dict[str, Any] | None = None,
    ) -> tuple[dict, dict]:
        """Run resolve, then deep_scan, on the fixture; return both documents as written."""
        config = deep_fakes.fake_config(self.temp_dir, tools)
        patches = {**engine_patches(engine or deep_fakes.FAKE_ENGINE), **(extra or {})}
        with ExitStack() as stack:
            deep_fakes.install_fakes(stack, Sandbox, patches, outcome)
            run_check(Check.RESOLVE, self.run, config=config)
            run_check(Check.DEEP_SCAN, self.run, config=config)
        return self.run.read("resolve.json"), self.run.read("deep_scan.json")

    def normal(self, document: dict) -> dict:
        """The document as the goldens record it."""
        return deep_fakes.normalise(document, deep_fakes.run_id_of(self.run))

    def assert_valid(self, document: dict, schema: str) -> None:
        """The document is not an invalid record and matches its schema."""
        self.assertFalse(is_invalid_record(document), document.get("errors"))
        self.assertEqual([issue.line() for issue in validate(document, schema).issues], [])


class DeepScanRunTests(DeepRunCase):
    """deep_scan through the registry reproduces the pre-migration output."""

    def test_matches_golden(self):
        """Same output as before, in the same tool order, and valid; each step's payload matches its schema."""
        _, document = self.run_deep()
        expected = golden("deep_scan")
        self.assertEqual(self.normal(document), expected)
        self.assertEqual(list(document["tools"]), list(expected["tools"]))
        self.assertIn("govulncheck", document["tools"])
        self.assertEqual(document["check"], "deep_scan")
        self.assert_valid(document, "data/deep_scan.schema.json")
        for step, tool in DEEP_STEPS.items():
            with self.subTest(step=str(step)):
                self.assertEqual(validate(document["tools"], tool.schema).issues, [])
        self.assertTrue(document["artifacts"])

    def test_switches(self):
        """With grype and the full clone off, neither runs, nor sigverify or the history leak scan."""
        _, document = self.run_deep(tools={"grype": "off", "full_clone": "off"})
        tools = document["tools"]
        self.assertNotIn("grype", tools)
        self.assertNotIn("full_clone", tools)
        self.assertNotIn("sigverify", tools)
        self.assertNotIn("history", tools["betterleaks"])
        self.assertIn("tree", tools["betterleaks"])
        self.assert_valid(document, "data/deep_scan.schema.json")

    def test_failing_step_is_recorded(self):
        """A step that raises keeps what it recorded, adds today's error text, and later steps still run."""

        def boom(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("boom")

        with self.assertLogs("repo-risk", "INFO") as logs:
            _, document = self.run_deep(extra={"repo_risk.deep.scan.sbom._grype": boom})
        self.assertEqual(document["errors"], ["syft/grype: RuntimeError: boom"])
        self.assertIn("syft", document["tools"])
        self.assertNotIn("grype", document["tools"])
        self.assertIn("scc", document["tools"])
        self.assertIn("deep_scan: syft/grype failed: boom", "\n".join(logs.output))
        self.assert_valid(document, "data/deep_scan.schema.json")

    def test_engine_unavailable(self):
        """Without an engine both records say so, as before, and validate."""
        resolve, document = self.run_deep(engine=deep_fakes.NO_ENGINE)
        self.assertEqual(self.normal(document), golden("deep_scan_no_engine"))
        self.assertEqual(document["status"], "engine_unavailable")
        self.assert_valid(document, "data/deep_scan.schema.json")
        self.assertEqual(self.normal(resolve), golden("resolve_no_engine"))
        self.assert_valid(resolve, "data/resolve.schema.json")

    def test_failed_and_timed_out_tools(self):
        """Runs that fail or time out with no output still give valid records (never a quarantined file)."""
        for outcome in ("failed", "timeout"):
            with self.subTest(outcome=outcome):
                resolve, document = self.run_deep(outcome=outcome)
                self.assertEqual(document["status"], "ok")
                self.assert_valid(document, "data/deep_scan.schema.json")
                self.assert_valid(resolve, "data/resolve.schema.json")


class ResolveRunTests(DeepRunCase):
    """resolve through the registry reproduces the pre-migration output."""

    def test_matches_golden(self):
        """Same output as before, and valid."""
        resolve, _ = self.run_deep()
        self.assertEqual(self.normal(resolve), golden("resolve"))
        self.assertIn("resolved/npm/root/package-lock.json", resolve["lockfiles"])
        go_item = next(item for item in resolve["items"] if item["ecosystem"] == "Go")
        self.assertEqual(go_item["modules"], 2)
        self.assert_valid(resolve, "data/resolve.schema.json")


class WrapperTests(unittest.TestCase):
    """The scripts/ entry points still work."""

    def test_help(self):
        """--help works for each deep-mode wrapper, and sandbox.py alone prints its docstring."""
        for name in ("sandbox", "deep_scan", "resolve"):
            with self.subTest(name=name):
                completed = subprocess.run(
                    [sys.executable, "-I", f"scripts/{name}.py", "--help"],
                    capture_output=True,
                    cwd=PLUGIN_ROOT,
                    check=False,
                    text=True,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertTrue(completed.stdout.startswith("usage:"))
        completed = subprocess.run(
            [sys.executable, "-I", "scripts/sandbox.py"], capture_output=True, cwd=PLUGIN_ROOT, check=False, text=True
        )
        self.assertTrue(completed.stdout.startswith("Container sandbox for deep mode (Podman or Docker)."))

    def test_collect_imports_detect_engine(self):
        """scripts/collect.py's `from sandbox import detect_engine` still resolves to the package's."""
        with mock.patch.object(sys, "path", [str(PLUGIN_ROOT / "scripts"), *sys.path]):
            sys.modules.pop("sandbox", None)
            import sandbox  # noqa: PLC0415 - the wrapper is imported the way collect.py does

            from repo_risk.deep.sandbox import detect_engine  # noqa: PLC0415

            self.assertIs(sandbox.detect_engine, detect_engine)


if __name__ == "__main__":
    unittest.main()
