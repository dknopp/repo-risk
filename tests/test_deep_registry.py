"""Deep mode in the registry: every step is a sandboxed Tool with a schema, in today's order with today's labels."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from itertools import combinations
from pathlib import Path

from repo_risk.checks import DEEP_STEPS, PENDING_REVIEW, REGISTRY, Check, DeepStep, pending_review
from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.core.paths import SCHEMA_DIR
from repo_risk.deep.scan import constants
from repo_risk.deep.scan.base import SandboxedStep
from repo_risk.deep.scan.context import Deep, DeepContext
from repo_risk.tools import (
    ContainerImage,
    License,
    Mode,
    Results,
    RunContext,
    SandboxedTool,
    SelfDefinedTool,
    ToolUnavailableError,
)

LABELS = [
    "full clone",
    "betterleaks",
    "sigverify",
    "syft/grype",
    "govulncheck",
    "malcontent",
    "capa",
    "guarddog",
    "ci",
    "opengrep",
    "scancode",
    "scc",
]
CONTAINER_DIR = PLUGIN_ROOT / "container"


def schema_of(relative: str) -> dict:
    """A schema under schemas/."""
    return json.loads((SCHEMA_DIR / relative).read_text(encoding="utf-8"))


def arg_value(containerfile: str, name: str) -> str:
    """The default value of an ARG in a Containerfile, read independently of ContainerImage."""
    text = (CONTAINER_DIR / containerfile).read_text(encoding="utf-8")
    return re.search(rf"^ARG {name}=(\S+)$", text, re.M).group(1)


class StubStep(SandboxedStep):
    """A step whose scan records one key and then fails."""

    label = "stub"
    config_key = "stub"

    def __init__(self) -> None:
        super().__init__("stub", "a stub step", sources=(constants.SCC,))
        self.scanned = False

    def scan(self, deep: Deep, results: Results) -> None:
        """Record a key, then raise."""
        self.scanned = True
        results.payload["a"] = {"status": Status.OK}
        raise RuntimeError("boom")


class FakeDeep:
    """Just enough of Deep for the step template."""

    def __init__(self, switches: dict[str, str]) -> None:
        self.switches = switches

    def enabled(self, name: str) -> bool:
        """Whether the switch is on."""
        return self.switches.get(name, "on") != "off"


class DeepStepRegistryTests(unittest.TestCase):
    """DEEP_STEPS holds every deep_scan step."""

    def test_order_and_labels(self):
        """The registry follows DeepStep, in deep_scan's order and with its labels."""
        self.assertEqual(list(DEEP_STEPS), list(DeepStep))
        self.assertEqual(len(DEEP_STEPS), 12)
        self.assertEqual([tool.label for tool in DEEP_STEPS.values()], LABELS)

    def test_each_step(self):
        """Each step is a deep-mode Tool with an existing schema, its programs pinned and licensed."""
        for step, tool in DEEP_STEPS.items():
            with self.subTest(step=str(step)):
                self.assertEqual(tool.name, step.value)
                self.assertTrue(tool.requires_sandbox)
                self.assertEqual(tool.mode, Mode.DEEP)
                self.assertIsInstance(tool, SandboxedTool | SelfDefinedTool)
                self.assertEqual(tool.schema, f"deep/{step}.schema.json")
                self.assertTrue((SCHEMA_DIR / tool.schema).is_file())
                if isinstance(tool, SandboxedTool):
                    for source in tool.sources:
                        self.assertIsInstance(source.license, License)
                        self.assertIsNotNone(source.pinned_version(), source.name)
                    licenses_differ = len(set(tool.licenses.values())) > 1
                    self.assertEqual(tool.license is None, licenses_differ)
                    self.assertEqual(licenses_differ, step == DeepStep.CI)

    def test_schemas_cover_the_steps(self):
        """One schema per step, all composed by deep_scan.schema.json, and no key claimed by two steps."""
        stems = {path.name.removesuffix(".schema.json") for path in (SCHEMA_DIR / "deep").glob("*.schema.json")}
        self.assertEqual(stems - {"common"}, {step.value for step in DeepStep})
        tools = schema_of("data/deep_scan.schema.json")["properties"]["tools"]
        self.assertEqual({ref["$ref"] for ref in tools["allOf"]}, {f"../deep/{step}.schema.json" for step in DeepStep})
        keys = {step: set(schema_of(f"deep/{step}.schema.json")["properties"]) for step in DeepStep}
        for first, second in combinations(DeepStep, 2):
            self.assertFalse(keys[first] & keys[second], (first, second))

    def test_deep_checks(self):
        """resolve and deep_scan are deep, long-running, self-defined checks pending review."""
        for check in (Check.RESOLVE, Check.DEEP_SCAN):
            with self.subTest(check=str(check)):
                tool = REGISTRY[check]
                self.assertEqual(tool.mode, Mode.DEEP)
                self.assertTrue(tool.long_running)
                self.assertIsInstance(tool, SelfDefinedTool)
                self.assertIsNone(tool.decision)
        self.assertLessEqual({Check.RESOLVE, Check.DEEP_SCAN, DeepStep.SIGVERIFY}, PENDING_REVIEW)
        self.assertEqual(set(pending_review()), set(PENDING_REVIEW))
        self.assertTrue({check.value for check in Check}.isdisjoint({step.value for step in DeepStep}))


class ContainerImageTests(unittest.TestCase):
    """Container programs read their pins from container/."""

    def test_pins(self):
        """ARG, lock-file and digest pins, as written in container/."""
        self.assertEqual(constants.SYFT.pinned_version(), arg_value("Containerfile.tools", "SYFT_VERSION"))
        self.assertEqual(constants.GOVULNCHECK.pinned_version(), arg_value("Containerfile.go", "GOVULNCHECK_VERSION"))
        lock = (CONTAINER_DIR / "guarddog.lock").read_text(encoding="utf-8")
        self.assertEqual(constants.GUARDDOG.pinned_version(), re.search(r"^guarddog==(\S+)", lock, re.M).group(1))
        self.assertTrue(constants.MALCONTENT.pinned_version().startswith("sha256:"))

    def test_unknown(self):
        """An unknown image or ARG is not pinned, and the program is never found on the host."""
        self.assertIsNone(ContainerImage("x", "no-such-image", License.MIT).pinned_version())
        self.assertIsNone(ContainerImage("x", "tools", License.MIT, version_arg="NO_SUCH_VERSION").pinned_version())
        with self.assertRaises(ToolUnavailableError):
            constants.SYFT.locate()

    def test_needs_a_source(self):
        """A sandboxed tool without programs is refused."""
        with self.assertRaises(ValueError):
            StubSandboxed("empty", "no programs", sources=())


class StubSandboxed(SandboxedTool):
    """A sandboxed tool for constructor tests."""

    def run(self, context: RunContext) -> Results:
        """Never run in these tests."""
        raise NotImplementedError


class StepTemplateTests(unittest.TestCase):
    """The shared step template: switch, guard and partial results."""

    def context(self, switches: dict[str, str]) -> RunContext:
        """A DeepContext around a FakeDeep."""
        return DeepContext(Run(self.temp_dir), {}, deep=FakeDeep(switches))

    def setUp(self):
        """A scratch run root."""
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        """Remove the scratch run root."""
        Path(self.temp_dir).rmdir()

    def test_disabled(self):
        """A switched-off step is skipped without scanning."""
        step = StubStep()
        results = step.run(self.context({"stub": "off"}))
        self.assertEqual(results.status, Status.SKIPPED)
        self.assertEqual(results.payload, {})
        self.assertFalse(step.scanned)

    def test_failure_keeps_partial_payload(self):
        """A raising scan is an error with today's text and log line; what it recorded stays."""
        with self.assertLogs("repo-risk", "INFO") as logs:
            results = StubStep().run(self.context({}))
        self.assertEqual(results.status, Status.ERROR)
        self.assertEqual(results.payload, {"a": {"status": Status.OK}})
        self.assertEqual(results.errors, ["stub: RuntimeError: boom"])
        self.assertIn("deep_scan: stub failed: boom", "\n".join(logs.output))

    def test_needs_deep_context(self):
        """A plain RunContext is refused."""
        with self.assertRaises(TypeError):
            StubStep().run(RunContext(Run(self.temp_dir), {}))


if __name__ == "__main__":
    unittest.main()
