"""The repo_forensics check: its modes, records, log lines and registry entry. repo-forensics never runs."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from repo_risk.checks import REGISTRY, Check, run_check, script_name
from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.core.validation import to_plain, validate
from repo_risk.source.forensics import LICENSE_NOTICE, RepoForensicsTool
from repo_risk.source.forensics.cli import main
from repo_risk.source.forensics.constants import NO_BASH_DETAIL, NOT_FOUND_DETAIL
from repo_risk.tools import ExternalTool, License, RunContext

SCHEMA = "data/repo_forensics.schema.json"
TOOL = "repo_risk.source.forensics.tool"


class ForensicsCase(unittest.TestCase):
    """A temporary run and a fake installed program."""

    def setUp(self):
        """An empty run, and a file standing in for the installed repo-forensics."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.run_dir = Run.create(temp_dir.name)
        self.program = self.run_dir.root / "repo-forensics"
        self.program.write_text("", encoding="utf-8")
        self.find_install = self.patch(f"{TOOL}.find_install", return_value=str(self.program))

    def patch(self, target, **options):
        """Patch a dotted name for the length of the test."""
        patcher = mock.patch(target, **options)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def execute(self, **options):
        """Patch the program run."""
        patcher = mock.patch.object(RepoForensicsTool, "execute", **options)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def check(self, config=None):
        """Run the check and require a schema-valid record."""
        results = run_check(Check.REPO_FORENSICS, self.run_dir, config={} if config is None else config)
        self.assertEqual(validate(to_plain(results.to_json()), SCHEMA).issues, [])
        self.assertNotEqual(self.run_dir.read("repo_forensics.json")["status"], "invalid")
        return results


class NotRunTests(ForensicsCase):
    """Native, missing and unrunnable."""

    def test_native(self):
        """Disabled, without looking for the program."""
        results = self.check({"forensics_engine": "native"})
        self.assertEqual(results.status, Status.DISABLED)
        self.assertEqual(results.payload, {"mode": "native", "license_notice": LICENSE_NOTICE})
        self.find_install.assert_not_called()

    def test_not_found(self):
        """not_installed in auto mode, required_missing when required."""
        self.find_install.return_value = None
        results = self.check()
        self.assertEqual(results.status, Status.NOT_FOUND)
        self.assertEqual(results.payload["detail"], NOT_FOUND_DETAIL)
        self.assertNotIn("reason", results.payload)
        self.assertEqual(results.errors, [NOT_FOUND_DETAIL])
        config = {"forensics_engine": "repo-forensics", "repo_forensics": {"show_license_notice": False}}
        required = self.check(config)
        self.assertEqual(required.status, Status.REQUIRED_MISSING)
        self.assertIsNone(required.payload["license_notice"])

    def test_no_bash(self):
        """A .sh script with no bash is an error, with no command recorded."""
        self.find_install.return_value = str(self.run_dir.root / "run_forensics.sh")
        self.patch(f"{TOOL}.find_bash", return_value=None)
        results = self.check()
        self.assertEqual((results.status, results.payload["detail"]), (Status.ERROR, NO_BASH_DETAIL))
        self.assertLessEqual({"command", "install_path", "error"} & set(results.payload), set())


class RanTests(ForensicsCase):
    """What a run of the program is recorded as."""

    def test_completed(self):
        """Exit 2 is a completed run; its JSON is parsed."""
        completed = subprocess.CompletedProcess([], 2, b'noise {"findings": []}', b"e")
        self.execute(return_value=completed)
        results = self.check()
        payload = results.payload
        self.assertEqual(results.status, Status.OK)
        self.assertEqual(payload["exit_meaning"], "tool verdict: do not install")
        self.assertEqual((payload["parsed"], payload["text_excerpt"]), ({"findings": []}, None))
        self.assertEqual(payload["raw_output"], "data/scanner_raw/repo-forensics.out")
        self.assertEqual(payload["command"], ["repo-forensics", "src", "--format", "json", "--offline"])
        self.assertEqual(payload["install_path"], str(self.program))
        self.assertIsNone(results.tool_version)

    def test_variants(self):
        """offline off, an unexpected exit code and output that is not JSON."""
        self.execute(return_value=subprocess.CompletedProcess([], 5, b"plain text", b""))
        results = self.check({"repo_forensics": {"offline": False}})
        self.assertEqual(results.status, Status.FAILED)
        self.assertNotIn("--offline", results.payload["command"])
        self.assertEqual((results.payload["parsed"], results.payload["text_excerpt"]), (None, "plain text"))

    def test_timeout_and_os_error(self):
        """A timeout keeps the command; an OSError is an error with its detail."""
        execute = self.execute(side_effect=subprocess.TimeoutExpired("x", 1))
        results = self.check()
        self.assertEqual(results.status, Status.TIMEOUT)
        self.assertLessEqual({"command", "install_path"}, set(results.payload))
        self.assertNotIn("exit_code", results.payload)
        execute.side_effect = OSError("x")
        results = self.check()
        self.assertEqual((results.status, results.payload["detail"]), (Status.ERROR, "x"))

    def test_environment(self):
        """No credentials reach the program."""
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "secret"}):
            environment = RepoForensicsTool().environment(RunContext(self.run_dir))
        self.assertNotIn("GITHUB_TOKEN", environment)


class CommandLineTests(ForensicsCase):
    """main()'s log lines, the registry and the wrapper."""

    def setUp(self):
        """A fixed config and argument list, whatever the machine's config says."""
        super().setUp()
        self.patch("repo_risk.checks.load_config", return_value={})
        self.patch("sys.argv", new=["forensics_adapter.py", str(self.run_dir.root)])

    def test_log_lines(self):
        """The status when not found, the exit code after a run."""
        self.execute(return_value=subprocess.CompletedProcess([], 2, b"{}", b""))
        with self.assertLogs("repo-risk") as logs:
            main()
        self.assertIn("repo-forensics: ok (exit 2)", logs.output[0])
        self.find_install.return_value = None
        with self.assertLogs("repo-risk") as logs:
            main()
        self.assertIn("repo-forensics: not_installed", logs.output[0])

    def test_registry(self):
        """A licensed external tool, run by scripts/forensics_adapter.py."""
        tool = REGISTRY[Check.REPO_FORENSICS]
        self.assertIsInstance(tool, ExternalTool)
        self.assertEqual(tool.license, License.POLYFORM_NONCOMMERCIAL_1_0_0)
        self.assertEqual(script_name(Check.REPO_FORENSICS), "forensics_adapter")

    def test_wrapper_help(self):
        """scripts/forensics_adapter.py starts under isolated mode."""
        script = PLUGIN_ROOT / "scripts" / "forensics_adapter.py"
        completed = subprocess.run([sys.executable, "-I", str(script), "--help"], capture_output=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(b"usage:", completed.stdout)


if __name__ == "__main__":
    unittest.main()
