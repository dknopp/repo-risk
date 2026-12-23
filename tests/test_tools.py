"""The Tool interface, the Results record and the pinned tool sources in repo_risk.tools."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.tools import (
    ExternalTool,
    Finding,
    HostToolsEntry,
    License,
    Location,
    Mode,
    Results,
    RunContext,
    SelfDefinedTool,
    Severity,
    Tool,
    ToolGroup,
    ToolSource,
    ToolUnavailableError,
    UserInstalled,
    UvLockPackage,
)
from repo_risk.tools import base as tools_base
from repo_risk.tools.sources import SourceKind


class StubTool(Tool):
    """A minimal concrete Tool."""

    def run(self, context: RunContext) -> Results:
        """Return a finished OK result."""
        return Results(check=self.name, tool="stub").finish(Status.OK)


class StubSelfDefined(SelfDefinedTool):
    """A minimal concrete SelfDefinedTool."""

    def run(self, context: RunContext) -> Results:
        """Return a finished OK result."""
        return Results(check=self.name, tool="repo-risk").finish(Status.OK)


class StubSource(ToolSource):
    """A source whose executable is this Python, or which is unavailable."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.located = 0

    @property
    def name(self) -> str:
        """The stub program's name."""
        return "stubtool"

    @property
    def kind(self) -> SourceKind:
        """Pretend to be pinned in uv.lock."""
        return SourceKind.UV_LOCK

    def pinned_version(self) -> str | None:
        """A fixed version."""
        return "1.0"

    def locate(self) -> Path:
        """This interpreter, or the configured error."""
        self.located += 1
        if self.error:
            raise self.error
        return Path(sys.executable)


class StubExternal(ExternalTool):
    """An ExternalTool that runs this Python to print an empty JSON list."""

    def __init__(self, source: ToolSource, skip: str | None = None) -> None:
        super().__init__("stub", "stub external tool", license=License.MIT, source=source)
        self.skip = skip
        self.finalized_with: Status | None = None

    def initial_payload(self, context: RunContext) -> dict[str, Any]:
        """One payload key every outcome carries."""
        return {"engine": "stubtool"}

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """The configured skip reason."""
        return self.skip

    def report_version(self, executable: Path) -> str | None:
        """A fixed version (python --version would do, but this keeps the test fast)."""
        return "stubtool 1.0"

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """Print an empty JSON list; runs no target code."""
        return [str(executable), "-c", "print('[]')"]

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Record the parsed output and finish OK."""
        results.payload["items"] = json.loads(completed.stdout.decode())
        results.finish(Status.OK)

    def finalize(self, context: RunContext, results: Results) -> None:
        """Remember the status finalize saw."""
        self.finalized_with = results.status


class ModeTests(unittest.TestCase):
    """The mode is derived from long_running and requires_sandbox."""

    def test_modes(self):
        """Lite only when neither flag is set."""
        self.assertEqual(StubTool("a", "d").mode, Mode.LITE)
        self.assertEqual(StubTool("a", "d", long_running=True).mode, Mode.DEEP)
        self.assertEqual(StubTool("a", "d", requires_sandbox=True).mode, Mode.DEEP)
        self.assertEqual(StubTool("a", "d", True, True).mode, Mode.DEEP)

    def test_abstract_classes(self):
        """Tool, ExternalTool and SelfDefinedTool cannot be instantiated directly."""
        with self.assertRaises(TypeError):
            Tool("a", "d")  # type: ignore[abstract]
        with self.assertRaises(TypeError):
            ExternalTool("a", "d", source=StubSource())  # type: ignore[abstract]
        with self.assertRaises(TypeError):
            SelfDefinedTool("a", "d", decision=None)  # type: ignore[abstract]


class SelfDefinedToolTests(unittest.TestCase):
    """A self-defined tool names its decision or is pending review."""

    def test_pending_review(self):
        """None is pending review; a decision is not."""
        self.assertTrue(StubSelfDefined("a", "d", decision=None).pending_review)
        self.assertFalse(StubSelfDefined("a", "d", decision="docs/checks-review.md#decisions").pending_review)

    def test_blank_decision_rejected(self):
        """A blank decision is neither a decision nor pending review."""
        for blank in ("", "  "):
            with self.assertRaises(ValueError):
                StubSelfDefined("a", "d", decision=blank)


class ResultsTests(unittest.TestCase):
    """The Results envelope and its JSON."""

    def test_key_order(self):
        """Envelope first, then the payload in order, then artifacts, errors and normalised findings."""
        results = Results(check="demo", tool="stubtool", payload={"zeta": 1, "alpha": 2})
        self.assertEqual(
            list(results.to_json()),
            ["check", "status", "tool", "tool_version", "started", "finished", "zeta", "alpha"]
            + ["artifacts", "errors", "normalized_findings"],
        )

    def test_envelope_collisions(self):
        """Payload keys `check` and `errors` clash with the envelope; `error` is allowed."""
        for key in ("check", "errors"):
            with self.assertRaises(ValueError):
                Results(check="demo", tool="t", payload={key: 1}).to_json()
        self.assertEqual(Results(check="demo", tool="t", payload={"error": "x"}).to_json()["error"], "x")

    def test_finish_and_unassessable(self):
        """A fresh result is ERROR and unassessable; finish sets the status and time."""
        results = Results(check="demo", tool="t")
        self.assertEqual(results.status, Status.ERROR)
        self.assertTrue(results.unassessable)
        self.assertIsNone(results.finished)
        self.assertIs(results.finish(Status.OK), results)
        self.assertIsNotNone(results.finished)
        self.assertFalse(results.unassessable)
        self.assertFalse(results.finish(Status.SKIPPED).unassessable)
        self.assertTrue(results.finish(Status.NOT_INSTALLED).unassessable)

    def test_finding_json(self):
        """A finding's JSON has a string severity and a location object."""
        finding = Finding("rule", Severity.HIGH, "Title", Location("a/b.yml", 3), None, "tool")
        self.assertEqual(
            finding.to_json(),
            {
                "id": "rule",
                "severity": "high",
                "title": "Title",
                "location": {"path": "a/b.yml", "line": 3},
                "evidence": None,
                "source_tool": "tool",
            },
        )
        self.assertIsNone(Finding("r", Severity.LOW, "t", None, None, "x").to_json()["location"])

    def test_write(self):
        """write() puts the record in data/<check>.json."""
        with tempfile.TemporaryDirectory() as temp_root:
            run = Run.create(temp_root)
            path = Results(check="demo", tool="t").finish(Status.OK).write(run)
            self.assertEqual(path, run.data_dir / "demo.json")
            self.assertEqual(run.read("demo.json")["status"], "ok")


class LicenseTests(unittest.TestCase):
    """License values are SPDX ids."""

    def test_values(self):
        """Values are unique and look like SPDX ids."""
        values = [member.value for member in License]
        self.assertEqual(len(values), len(set(values)))
        for value in values:
            self.assertRegex(value, r"^[A-Za-z0-9.+-]+$")


class UvLockPackageTests(unittest.TestCase):
    """A package pinned in uv.lock."""

    def test_pinned_version(self):
        """zizmor's uv.lock version matches its pyproject.toml pin; unknown packages give None."""
        project = tomllib.loads((PLUGIN_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pin = next(dep for dep in project["project"]["dependencies"] if dep.startswith("zizmor=="))
        self.assertEqual(UvLockPackage("zizmor").pinned_version(), pin.split("==", 1)[1])
        self.assertIsNone(UvLockPackage("no-such-package-here").pinned_version())

    def test_missing_executable(self):
        """Without an executable beside this Python, locate() raises with today's reason text."""
        with (
            mock.patch("repo_risk.tools.sources.shutil.which", return_value=None),
            self.assertRaises(ToolUnavailableError) as raised,
        ):
            UvLockPackage("demo").locate()
        self.assertEqual(
            str(raised.exception), "demo is not installed beside this Python; run the scripts with `uv run --locked`"
        )


class HostToolsEntryTests(unittest.TestCase):
    """A binary pinned in config/host-tools.json."""

    def test_pinned_version(self):
        """osv-scanner's version comes from the manifest; unknown tools give None."""
        manifest = json.loads((PLUGIN_ROOT / "config" / "host-tools.json").read_text(encoding="utf-8"))
        entry = HostToolsEntry("osv-scanner", ensure=Path)
        self.assertEqual(entry.pinned_version(), manifest["tools"]["osv-scanner"]["version"])
        self.assertIsNone(HostToolsEntry("no-such-tool", ensure=Path).pinned_version())

    def test_locate(self):
        """ensure()'s path is returned; its errors become ToolUnavailableError."""
        self.assertEqual(HostToolsEntry("x", ensure=lambda name: Path("bin") / name).locate(), Path("bin") / "x")

        def boom(name: str) -> Path:
            raise RuntimeError("boom")

        with self.assertRaises(ToolUnavailableError) as raised:
            HostToolsEntry("x", ensure=boom).locate()
        self.assertEqual(str(raised.exception), "boom")


class ExternalToolTests(unittest.TestCase):
    """The ExternalTool template: a missing or failing program is never clean."""

    def setUp(self):
        """A fresh run directory."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.context = RunContext(Run.create(self.temp_dir.name), {})

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    def test_happy_path(self):
        """The program runs and parse() finishes OK; finalize sees the final status."""
        tool = StubExternal(StubSource())
        results = tool.run(self.context)
        self.assertEqual(results.status, Status.OK)
        self.assertEqual(results.payload, {"engine": "stubtool", "items": []})
        self.assertEqual(results.tool, "stubtool")
        self.assertEqual(results.tool_version, "stubtool 1.0")
        self.assertIsNotNone(results.started)
        self.assertIsNotNone(results.finished)
        self.assertEqual(tool.finalized_with, Status.OK)
        self.assertEqual(tool.pinned_version, "1.0")

    def test_skipped(self):
        """A skip reason finishes SKIPPED without locating the program."""
        source = StubSource()
        tool = StubExternal(source, skip="nothing to scan")
        results = tool.run(self.context)
        self.assertEqual(results.status, Status.SKIPPED)
        self.assertEqual(results.payload["reason"], "nothing to scan")
        self.assertEqual(source.located, 0)
        self.assertEqual(tool.finalized_with, Status.SKIPPED)

    def test_not_installed(self):
        """A missing program is NOT_INSTALLED and unassessable, with the reason recorded."""
        tool = StubExternal(StubSource(ToolUnavailableError("gone")))
        results = tool.run(self.context)
        self.assertEqual(results.status, Status.NOT_INSTALLED)
        self.assertTrue(results.unassessable)
        self.assertEqual(results.payload["reason"], "gone")
        self.assertEqual(results.errors, ["gone"])
        self.assertEqual(tool.finalized_with, Status.NOT_INSTALLED)

    def test_timeout(self):
        """A timeout is TIMEOUT and unassessable."""
        tool = StubExternal(StubSource())
        with mock.patch.object(tool, "execute", side_effect=subprocess.TimeoutExpired("x", 1)):
            results = tool.run(self.context)
        self.assertEqual(results.status, Status.TIMEOUT)
        self.assertTrue(results.unassessable)
        self.assertEqual(results.errors, ["stubtool timed out after 600 s"])

    def test_os_error(self):
        """An OSError is ERROR with the message as payload `error`."""
        tool = StubExternal(StubSource())
        with mock.patch.object(tool, "execute", side_effect=OSError("x")):
            results = tool.run(self.context)
        self.assertEqual(results.status, Status.ERROR)
        self.assertEqual(results.payload["error"], "x")
        self.assertEqual(results.errors, ["x"])

    def test_timeout_config(self):
        """deep.tool_timeout_seconds overrides the default timeout."""
        tool = StubExternal(StubSource())
        context = RunContext(self.context.run, {"deep": {"tool_timeout_seconds": 7}})
        self.assertEqual(tool.timeout(context), 7)

    def test_save_raw(self):
        """Raw output goes to data/scanner_raw, truncated, recorded as a POSIX run-relative path."""
        tool = StubExternal(StubSource())
        results = Results(check="stub", tool="stubtool")
        with mock.patch.object(tools_base, "RAW_OUTPUT_LIMIT", 4):
            relative = tool.save_raw(self.context, results, "abcdefgh", "stub.json")
        self.assertEqual(relative, "data/scanner_raw/stub.json")
        self.assertEqual(results.artifacts, ["data/scanner_raw/stub.json"])
        saved = self.context.run.data_dir / "scanner_raw" / "stub.json"
        self.assertEqual(saved.read_text(encoding="utf-8"), "abcd")

    def test_environment_has_no_credentials(self):
        """Credential-like variables never reach an external tool."""
        secrets = {"GH_TOKEN": "x", "GITHUB_TOKEN": "x", "SOCKET_API_KEY": "x"}
        with mock.patch.dict(os.environ, secrets):
            env = tools_base.credential_free_environment()
        self.assertFalse(set(secrets) & set(env))


class UserInstalledTests(unittest.TestCase):
    """A tool the user installs is found on PATH and has no pinned version."""

    def setUp(self):
        """A source with two command names."""
        self.source = UserInstalled("program", ("first", "second"))

    def test_locate_tries_each_command(self):
        """The second name is used when only it is on PATH."""
        found = {"second": "/opt/second"}
        with mock.patch("repo_risk.tools.sources.shutil.which", side_effect=found.get):
            self.assertEqual(self.source.locate(), Path("/opt/second"))

    def test_missing(self):
        """Nothing on PATH raises with the names looked for; nothing is pinned."""
        nothing = mock.patch("repo_risk.tools.sources.shutil.which", return_value=None)
        with nothing, self.assertRaises(ToolUnavailableError) as raised:
            self.source.locate()
        self.assertEqual(str(raised.exception), "program is not installed (looked for first, second on PATH)")
        self.assertIsNone(self.source.pinned_version())
        self.assertEqual(self.source.kind, SourceKind.USER_INSTALLED)


class ExternalToolHookTests(unittest.TestCase):
    """The locate and prepare hooks, and save_raw's size limit."""

    def setUp(self):
        """A temporary run directory."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.context = RunContext(Run.create(temp_dir.name))

    def test_prepare_os_error(self):
        """An OSError from prepare() is ERROR, and the program never runs."""
        tool = StubExternal(StubSource())
        with (
            mock.patch.object(tool, "prepare", side_effect=OSError("no bash")),
            mock.patch.object(tool, "execute") as execute,
        ):
            results = tool.run(self.context)
        self.assertEqual(results.status, Status.ERROR)
        self.assertEqual(results.payload["error"], "no bash")
        execute.assert_not_called()

    def test_locate_override(self):
        """A locate() override that finds nothing is NOT_INSTALLED."""
        tool = StubExternal(StubSource())
        with mock.patch.object(tool, "locate", side_effect=ToolUnavailableError("gone")):
            results = tool.run(self.context)
        self.assertEqual(results.status, Status.NOT_INSTALLED)

    def test_save_raw_limit(self):
        """save_raw truncates to the limit it is given."""
        tool = StubExternal(StubSource())
        relative = tool.save_raw(self.context, Results(check="stub", tool="stub"), "x" * 9, "stub.out", limit=5)
        self.assertEqual((self.context.run.root / relative).read_text(encoding="utf-8"), "x" * 5)


class StubGroup(ToolGroup):
    """A minimal concrete ToolGroup."""

    def run(self, context: RunContext) -> Results:
        """Never run in these tests."""
        raise NotImplementedError


class ToolGroupTests(unittest.TestCase):
    """A group checks its members and names them."""

    def test_rejects_members(self):
        """An empty group, or a member in another mode, is refused."""
        slow = StubExternal(StubSource())
        slow.long_running = True
        with self.assertRaises(ValueError):
            StubGroup("group", "d", members=())
        with self.assertRaises(ValueError):
            StubGroup("group", "d", members=(slow,))

    def test_program(self):
        """The member programs are joined and de-duplicated."""
        first = StubExternal(UserInstalled("one", ("one",)))
        second = StubExternal(UserInstalled("two", ("two",)))
        group = StubGroup("group", "d", members=(first, first, second))
        self.assertEqual(group.program, "one+two")
        self.assertEqual(group.mode, Mode.LITE)


if __name__ == "__main__":
    unittest.main()
