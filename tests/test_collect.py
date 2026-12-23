"""collect's plan is derived from the registry: the same stages as before, and a wrapper for every check."""

from __future__ import annotations

import ast
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from repo_risk.checks import REGISTRY, Check, script_name
from repo_risk.core import PLUGIN_ROOT, Status
from repo_risk.pipeline import collect
from repo_risk.pipeline.cli import collect as collect_cli
from repo_risk.tools import (
    DEFAULT_COLLECT_TIMEOUT,
    CollectorSpec,
    CollectStage,
    Mode,
    Results,
    RunContext,
    SelfDefinedTool,
)

LITE_EXPECTED = [
    ["inventory", "dependencies", "workflows", "history"],
    ["packages", "health"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["scanners", "forensics_adapter"],
]
DEEP_EXPECTED = [
    ["inventory", "dependencies", "workflows", "history"],
    ["packages", "health"],
    ["resolve"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["deep_scan", "forensics_adapter"],
]


def planned_checks() -> list[Check]:
    """Every check collect runs in either mode."""
    return sorted({check for mode in Mode for stage in collect.stages_for(mode) for check in stage})


class StubTool(SelfDefinedTool):
    """A stand-in check for planning."""

    def __init__(self, name: str, spec: CollectorSpec | None, *, deep: bool = False) -> None:
        super().__init__(name, "stub", long_running=deep, decision="x")
        self.collector = spec

    def run(self, context: RunContext) -> Results:
        """Never run in these tests."""
        raise NotImplementedError


class PlanTests(unittest.TestCase):
    """The plan matches the former hard-coded stage lists."""

    def test_stage_order(self):
        """Same checks in the same order, inside stages too."""
        self.assertEqual(collect.stage_names(Mode.LITE), LITE_EXPECTED)
        self.assertEqual(collect.stage_names(Mode.DEEP), DEEP_EXPECTED)

    def test_every_check_is_collected(self):
        """A newly registered check without a CollectorSpec would silently never run."""
        for check, tool in REGISTRY.items():
            self.assertIsNotNone(tool.collector, check)

    def test_timeouts(self):
        """Only the deep collectors have longer timeouts."""
        longer = {Check.DEEP_SCAN: 14400, Check.RESOLVE: 7200}
        self.assertEqual(DEFAULT_COLLECT_TIMEOUT, 3600)
        for check, tool in REGISTRY.items():
            self.assertEqual(tool.collector.timeout, longer.get(check, DEFAULT_COLLECT_TIMEOUT), check)

    def test_wrapper_per_check(self):
        """Every check collect runs has its scripts/ entry point, calling the package."""
        for check in planned_checks():
            with self.subTest(check=check):
                path = collect.collector_path(script_name(check))
                if path.is_dir():
                    path = path / "__main__.py"
                self.assertTrue(path.is_file(), path)
                modules = [
                    node.module
                    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                    if isinstance(node, ast.ImportFrom) and "main" in [alias.name for alias in node.names]
                ]
                self.assertTrue(any(module.startswith("repo_risk.") for module in modules), path)

    def test_modes_and_replacements(self):
        """Lite checks are lite, deep-only ones deep, and replacements name lite collectors."""
        lite = {check for stage in collect.stages_for(Mode.LITE) for check in stage}
        deep = {check for stage in collect.stages_for(Mode.DEEP) for check in stage}
        self.assertEqual({REGISTRY[check].mode for check in lite}, {Mode.LITE})
        self.assertEqual({REGISTRY[check].mode for check in deep - lite}, {Mode.DEEP})
        for check, tool in REGISTRY.items():
            for name in tool.collector.replaces:
                self.assertIs(tool.mode, Mode.DEEP, check)
                self.assertIs(REGISTRY[Check(name)].mode, Mode.LITE, name)
                self.assertNotIn(Check(name), deep)

    def test_synthetic_plan(self):
        """Mode selects, replaces removes, empty stages are dropped and None is never planned."""
        registry = {
            Check.INVENTORY: StubTool("a", CollectorSpec(CollectStage.SOURCE)),
            Check.DEPENDENCIES: StubTool("b", CollectorSpec(CollectStage.SOURCE, replaces=("inventory",)), deep=True),
            Check.WORKFLOWS: StubTool("c", CollectorSpec(CollectStage.SCAN)),
            Check.HISTORY: StubTool("d", None),
        }
        with mock.patch.object(collect, "REGISTRY", registry):
            self.assertEqual(collect.stages_for(Mode.LITE), [[Check.INVENTORY], [Check.WORKFLOWS]])
            self.assertEqual(collect.stages_for(Mode.DEEP), [[Check.DEPENDENCIES], [Check.WORKFLOWS]])

    def test_no_hard_coded_lists(self):
        """The former lists are gone from the code."""
        for root in ("src", "scripts"):
            for path in (PLUGIN_ROOT / root).rglob("*.py"):
                text = path.read_text(encoding="utf-8")
                for needle in ("LITE_STAGES", "DEEP_STAGES", "TIMEOUTS ="):
                    self.assertNotIn(needle, text, path)


class MainTests(unittest.TestCase):
    """collect's command line, without starting any collector."""

    def setUp(self):
        """A run directory."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    def run_main(self, mode: dict, *arguments: str) -> str:
        """Run main() with a fixed mode and a fake collector runner; return what it printed."""

        def fake_run_one(check, run):
            name = script_name(check)
            return {"collector": name, "status": Status.OK, "seconds": 0.0, "log": "x", "tail": []}

        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["collect.py", str(self.root), *arguments]),
            mock.patch.object(collect_cli, "choose_mode", return_value=mode),
            mock.patch.object(collect_cli, "run_one", fake_run_one),
            redirect_stdout(output),
        ):
            collect_cli.main()
        return output.getvalue()

    def status(self) -> dict:
        """The written collect_status.json."""
        return json.loads((self.root / "data" / "collect_status.json").read_text(encoding="utf-8"))

    def test_skip(self):
        """--skip takes script names; the rest run in stage order."""
        output = self.run_main({"mode": "lite", "requested": "lite"}, "--skip", "history,forensics_adapter")
        status = self.status()
        expected = [name for stage in LITE_EXPECTED for name in stage if name not in ("history", "forensics_adapter")]
        self.assertEqual([record["collector"] for record in status["collectors"]], expected)
        self.assertEqual(status["skipped"], ["forensics_adapter", "history"])
        self.assertEqual(json.loads(output)["mode"], "lite")

    def test_required_missing(self):
        """A required but missing engine runs nothing and exits 4."""
        with self.assertRaises(SystemExit) as raised:
            self.run_main({"mode": "required_missing", "requested": "deep", "error": None})
        self.assertEqual(raised.exception.code, 4)
        self.assertEqual(self.status()["collectors"], [])


if __name__ == "__main__":
    unittest.main()
