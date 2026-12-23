"""The scanners check: which scanners run, the records they give and the registry entry. No real scanner needed."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from repo_risk.checks import REGISTRY, Check, run_check
from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.core.validation import to_plain, validate
from repo_risk.source.scanners import (
    LeaksScan,
    MalcontentArtifactsScan,
    MalcontentSourceScan,
    TrufflehogScan,
    parse_scanner_output,
)
from repo_risk.tools import Mode, RunContext, ToolGroup
from repo_risk.tools.sources import SourceKind

SCHEMA = "data/scanners.schema.json"
WHICH = "repo_risk.tools.sources.shutil.which"
NOT_INSTALLED = {"status": "not installed"}


class ScannerCase(unittest.TestCase):
    """A temporary run, with the named programs "installed" as this Python."""

    def setUp(self):
        """An empty temporary run."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.run_dir = Run.create(temp_dir.name)

    def install(self, *names):
        """Patch PATH lookups so only these names are found."""
        found = dict.fromkeys(names, sys.executable)
        patcher = mock.patch(WHICH, side_effect=found.get)
        patcher.start()
        self.addCleanup(patcher.stop)

    def patch(self, target, name, **options):
        """Patch an attribute for the length of the test."""
        patcher = mock.patch.object(target, name, **options)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def check(self, config=None):
        """Run the check and require a schema-valid record."""
        results = run_check(Check.SCANNERS, self.run_dir, config={} if config is None else config)
        self.assertEqual(validate(to_plain(results.to_json()), SCHEMA).issues, [])
        self.assertNotEqual(self.run_dir.read("scanners.json")["status"], "invalid")
        return results


class MissingTests(ScannerCase):
    """Missing or disabled scanners are never clean."""

    def test_nothing_installed(self):
        """Both entries are "not installed", and so is the check."""
        self.install()
        results = self.check()
        self.assertEqual(
            to_plain(results.payload),
            {
                "tools": {"malcontent": NOT_INSTALLED, "secrets": NOT_INSTALLED},
                "installed": [],
                "missing": ["malcontent", "secrets"],
            },
        )
        self.assertEqual(results.status, Status.NOT_INSTALLED)
        self.assertEqual(results.errors, ["not installed: malcontent", "not installed: secrets"])

    def test_secrets_off(self):
        """With secrets off there is no secrets entry."""
        self.install()
        results = self.check({"scanners": {"secrets": "off"}})
        self.assertEqual(list(results.payload["tools"]), ["malcontent"])

    def test_malcontent_off(self):
        """An installed malcontent that is off never runs."""
        self.install("mal")
        execute = self.patch(MalcontentSourceScan, "execute")
        results = self.check({"scanners": {"malcontent": "off"}})
        self.assertEqual(results.payload["tools"]["malcontent"], NOT_INSTALLED)
        execute.assert_not_called()


class MalcontentTests(ScannerCase):
    """malcontent's records, and partial coverage."""

    def setUp(self):
        """Only malcontent is installed."""
        super().setUp()
        self.install("mal")
        self.version = self.patch(MalcontentSourceScan, "report_version", return_value="malcontent 1.2")
        self.command = [sys.executable, "--format", "json", "analyze", str(self.run_dir.src)]

    def test_ran(self):
        """The record, the raw file and the gap left by the missing secrets scanner."""
        completed = subprocess.CompletedProcess([], 2, b'{"Files": {}}', b"warn")
        self.patch(MalcontentSourceScan, "execute", return_value=completed)
        results = self.check()
        self.assertEqual(
            to_plain(results.payload["tools"]["malcontent"]),
            {
                "version": "malcontent 1.2",
                "results": {
                    "source": {
                        "command": [Path(sys.executable).name, *self.command[1:]],
                        "status": "ok",
                        "exit_code": 2,
                        "raw_output": "data/scanner_raw/malcontent-src.out",
                        "parsed": {"Files": {}},
                        "stderr_tail": "warn",
                    }
                },
            },
        )
        self.assertEqual(results.artifacts, ["data/scanner_raw/malcontent-src.out"])
        self.assertTrue((self.run_dir.root / results.artifacts[0]).is_file())
        self.assertEqual(results.payload["installed"], ["malcontent"])
        self.assertEqual(results.status, Status.OK)
        self.assertEqual(results.errors, ["not installed: secrets"])

    def test_artifacts(self):
        """Non-empty artifacts/ get their own run, without asking the version again."""
        (self.run_dir.artifacts / "a.txt").write_text("x", encoding="utf-8")
        completed = subprocess.CompletedProcess([], 0, b"", b"")
        self.patch(MalcontentSourceScan, "execute", return_value=completed)
        results = self.check()
        runs = results.payload["tools"]["malcontent"]["results"]
        self.assertEqual(runs["artifacts"]["command"][-1], str(self.run_dir.artifacts))
        self.assertEqual(self.version.call_count, 1)

    def test_failed_exit(self):
        """An unexpected exit code fails the record and the check."""
        completed = subprocess.CompletedProcess([], 3, b"", b"")
        self.patch(MalcontentSourceScan, "execute", return_value=completed)
        results = self.check()
        self.assertEqual(results.payload["tools"]["malcontent"]["results"]["source"]["status"], "failed")
        self.assertEqual(results.status, Status.FAILED)

    def test_timeout_and_os_error(self):
        """The timeout and error records keep the full command."""
        execute = self.patch(MalcontentSourceScan, "execute")
        for error, expected in (
            (subprocess.TimeoutExpired("mal", 1), {"command": self.command, "status": "timeout"}),
            (OSError("boom"), {"command": self.command, "status": "error", "error": "boom"}),
        ):
            execute.side_effect = error
            results = self.check()
            self.assertEqual(to_plain(results.payload["tools"]["malcontent"]["results"]["source"]), expected)
            self.assertEqual(results.status, Status.FAILED)


class SecretsTests(ScannerCase):
    """betterleaks/gitleaks, else trufflehog."""

    def test_gitleaks(self):
        """`parsed` is rule, file and line from the report; secrets stay redacted."""
        self.install("gitleaks")
        self.patch(LeaksScan, "report_version", return_value="8.0")
        context = RunContext(self.run_dir)

        def execute(*_):
            command = LeaksScan().command(context, Path(sys.executable))
            report = Path(command[command.index("--report-path") + 1])
            findings = [{"RuleID": "aws", "File": "a.py", "StartLine": 3, "Secret": "REDACTED"}]
            report.write_text(json.dumps(findings), encoding="utf-8")
            return subprocess.CompletedProcess([], 0, b"", b"")

        self.patch(LeaksScan, "execute", side_effect=execute)
        results = self.check()
        secrets = results.payload["tools"]["secrets"]
        self.assertEqual((secrets["tool"], secrets["version"]), (Path(sys.executable).name, "8.0"))
        self.assertEqual(secrets["result"]["parsed"], [{"rule": "aws", "file": "a.py", "line": 3}])
        self.assertLessEqual({"--redact", "--exit-code", "0"}, set(secrets["result"]["command"]))
        self.assertIn("data/scanner_raw/secrets.json", results.artifacts)
        self.assertEqual(LeaksScan.version_flag, "version")

    def test_trufflehog_fallback(self):
        """trufflehog runs when neither leaks scanner is installed; its JSON lines are parsed."""
        self.install("trufflehog")
        self.patch(TrufflehogScan, "report_version", return_value=None)
        completed = subprocess.CompletedProcess([], 0, b'{"a":1}\n{"b":2}\n', b"")
        self.patch(TrufflehogScan, "execute", return_value=completed)
        secrets = self.check().payload["tools"]["secrets"]
        self.assertEqual(secrets["tool"], "trufflehog")
        self.assertEqual(secrets["result"]["parsed"], [{"a": 1}, {"b": 2}])


class HelperTests(ScannerCase):
    """Output parsing, the environment, the registry and the wrapper."""

    def test_parse_scanner_output(self):
        """JSON, else JSON lines (capped), else None."""
        self.assertIsNone(parse_scanner_output(""))
        self.assertIsNone(parse_scanner_output("garbage"))
        self.assertEqual(parse_scanner_output('{"a": 1}'), {"a": 1})
        self.assertEqual(len(parse_scanner_output('{"a":1}\n' * 2001)), 2000)

    def test_oversized_parsed_dropped(self):
        """Parsed JSON of MAX_OUT characters or more is left out of the record."""
        self.install("trufflehog")
        self.patch(TrufflehogScan, "report_version", return_value=None)
        completed = subprocess.CompletedProcess([], 0, b'{"a": "long enough"}', b"")
        self.patch(TrufflehogScan, "execute", return_value=completed)
        with mock.patch("repo_risk.source.scanners.programs.MAX_OUT", 5):
            result = self.check().payload["tools"]["secrets"]["result"]
        self.assertIsNone(result["parsed"])

    def test_environment(self):
        """The inherited environment, without colour."""
        with mock.patch.dict(os.environ, {"REPO_RISK_PROBE": "1"}):
            environment = MalcontentArtifactsScan().environment(RunContext(self.run_dir))
        self.assertEqual((environment["NO_COLOR"], environment["REPO_RISK_PROBE"]), ("1", "1"))

    def test_registry(self):
        """A lite group of four user-installed tools with their licenses."""
        tool = REGISTRY[Check.SCANNERS]
        self.assertIsInstance(tool, ToolGroup)
        self.assertEqual((tool.mode, tool.program), (Mode.LITE, "malcontent+betterleaks+trufflehog"))
        licenses = [str(member.license) for member in tool.members]
        self.assertEqual(licenses, ["Apache-2.0", "Apache-2.0", "MIT", "AGPL-3.0-only"])
        self.assertEqual({member.source.kind for member in tool.members}, {SourceKind.USER_INSTALLED})

    def test_wrapper_help(self):
        """scripts/scanners.py starts under isolated mode."""
        script = PLUGIN_ROOT / "scripts" / "scanners.py"
        completed = subprocess.run([sys.executable, "-I", str(script), "--help"], capture_output=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(b"usage:", completed.stdout)


if __name__ == "__main__":
    unittest.main()
