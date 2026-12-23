"""The check registry: every check has a Tool, and every hand-written check names its decision."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from repo_risk.checks import (
    PENDING_REVIEW,
    REGISTRY,
    Check,
    all_tools,
    decision_violations,
    pending_review,
    run_check,
    script_name,
)
from repo_risk.core import PLUGIN_ROOT, Run
from repo_risk.tools import ExternalTool, Mode, Results, RunContext, SandboxedTool, SelfDefinedTool, ToolGroup
from repo_risk.tools.sources import SourceKind

# the only tools allowed to be unpinned, as before they migrated; anything else must be pinned
UNPINNED_TOOLS = {"malcontent-src", "malcontent-artifacts", "secrets-leaks", "secrets-trufflehog", "repo_forensics"}


class StubSelfDefined(SelfDefinedTool):
    """A self-defined check for testing the decision rules."""

    def run(self, context: RunContext) -> Results:
        """Never run in these tests."""
        raise NotImplementedError


class StubExternal(ExternalTool):
    """An external check for testing the decision rules."""

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """Never run in these tests."""
        raise NotImplementedError

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Never run in these tests."""
        raise NotImplementedError


class RegistryTests(unittest.TestCase):
    """REGISTRY covers Check exactly and its tools are well formed."""

    def test_every_check_registered(self):
        """Every Check member has a registry entry named after it, and nothing else is registered."""
        self.assertEqual(set(REGISTRY), set(Check))
        for check, tool in REGISTRY.items():
            self.assertEqual(tool.name, check.value)
            self.assertIsInstance(tool, ExternalTool | SelfDefinedTool | ToolGroup | SandboxedTool, check)

    def test_decisions(self):
        """Every self-defined check or deep step names a decision or is pending review, with no stale entries."""
        self.assertEqual(decision_violations(all_tools(), PENDING_REVIEW), [])
        self.assertEqual(pending_review(), sorted(PENDING_REVIEW))

    def test_pending_review_list(self):
        """Each check pending review is a subtest, so the list shows up for the user's check review."""
        for check in pending_review():
            with self.subTest(pending_review=str(check)):
                self.assertIn(check, PENDING_REVIEW)

    def test_decision_files_exist(self):
        """A decision under docs/ points to an existing file."""
        for check, tool in all_tools().items():
            if isinstance(tool, SelfDefinedTool) and tool.decision and tool.decision.startswith("docs/"):
                self.assertTrue((PLUGIN_ROOT / tool.decision.split("#", 1)[0]).is_file(), check)

    def test_external_tools_pinned(self):
        """Every external tool, grouped ones too, has a license and, unless listed as unpinned, a pinned version."""
        tools = [
            member for tool in REGISTRY.values() for member in (tool.members if isinstance(tool, ToolGroup) else [tool])
        ]
        for tool in tools:
            if isinstance(tool, ExternalTool):
                self.assertIsNotNone(tool.license, tool.name)
                if tool.source.kind is SourceKind.USER_INSTALLED:
                    self.assertIn(tool.name, UNPINNED_TOOLS)
                else:
                    self.assertIsNotNone(tool.pinned_version, tool.name)

    def test_group_members(self):
        """Every member of a group is an external tool in the group's mode."""
        for check, tool in REGISTRY.items():
            if isinstance(tool, ToolGroup):
                for member in tool.members:
                    self.assertIsInstance(member, ExternalTool, check)
                    self.assertEqual(member.mode, tool.mode, check)

    def test_workflows_is_lite(self):
        """The workflows check runs in lite mode."""
        self.assertEqual(REGISTRY[Check.WORKFLOWS].mode, Mode.LITE)

    def test_entry_points(self):
        """Every check has a scripts/<name>.py or scripts/<name>/__main__.py entry point."""
        scripts = PLUGIN_ROOT / "scripts"
        for check in Check:
            name = script_name(check)
            self.assertTrue((scripts / f"{name}.py").is_file() or (scripts / name / "__main__.py").is_file(), check)


class DecisionViolationTests(unittest.TestCase):
    """decision_violations reports what the registry test must catch."""

    def setUp(self):
        """Stub tools: self-defined with and without a decision, and an external one."""
        self.undecided = StubSelfDefined("undecided", "d", decision=None)
        self.decided = StubSelfDefined("decided", "d", decision="docs/checks-review.md#decisions")
        self.external = StubExternal("external", "d", source=REGISTRY[Check.WORKFLOWS].source)

    def test_unlisted_pending(self):
        """A self-defined check with no decision that is not pending review is reported."""
        registry = {"undecided": self.undecided, "decided": self.decided, "external": self.external}
        self.assertEqual(len(decision_violations(registry, frozenset())), 1)
        self.assertIn("undecided", decision_violations(registry, frozenset())[0])
        self.assertEqual(decision_violations(registry, frozenset({"undecided"})), [])

    def test_stale_pending(self):
        """Pending entries that are decided, external or unregistered are reported."""
        registry = {"decided": self.decided, "external": self.external}
        self.assertEqual(len(decision_violations(registry, frozenset({"decided", "external", "gone"}))), 3)


class RunCheckTests(unittest.TestCase):
    """run_check runs a check through the registry and writes its JSON."""

    def test_skipped_workflows(self):
        """With no workflow files, workflows.json is skipped with today's keys and the envelope."""
        with tempfile.TemporaryDirectory() as temp_root:
            run = Run.create(temp_root)
            results = run_check(Check.WORKFLOWS, run, config={})
            report = run.read("workflows.json")
        self.assertEqual(results.status, "skipped")
        self.assertEqual(report["status"], "skipped")
        self.assertEqual(report["reason"], "no GitHub Actions files")
        self.assertEqual(report["engine"], "zizmor")
        self.assertEqual(report["workflow_files"], [])
        self.assertIn("notes", report)
        self.assertEqual(report["check"], "workflows")
        self.assertEqual(report["tool"], "zizmor")
        self.assertNotIn("version", report)


if __name__ == "__main__":
    unittest.main()
