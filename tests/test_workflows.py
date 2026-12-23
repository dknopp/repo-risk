"""The workflows check's zizmor parsing, without running zizmor."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.source.workflows import WorkflowsTool, zizmor_report
from repo_risk.tools import Location, Results, RunContext, Severity

sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))

import deep_summaries  # noqa: E402


def zizmor_finding(ident: str, severity: str, path: Path, row: int) -> dict:
    """One finding as zizmor's JSON reports it."""
    return {
        "ident": ident,
        "desc": f"{ident} description",
        "determinations": {"confidence": "High", "severity": severity, "persona": "Regular"},
        "locations": [
            {
                "symbolic": {"key": {"Local": {"given_path": str(path)}}},
                "concrete": {"location": {"start_point": {"row": row, "column": 0}}},
            }
        ],
    }


class ZizmorParseTests(unittest.TestCase):
    """WorkflowsTool.parse turns zizmor's report into today's keys plus normalised findings."""

    def setUp(self):
        """A run whose source tree has one workflow, and the tool."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.run = Run.create(self.temp_dir.name)
        self.workflow = self.run.src / ".github" / "workflows" / "x.yml"
        self.context = RunContext(self.run, {})
        self.tool = WorkflowsTool()
        self.report = [
            zizmor_finding("unpinned-uses", "Medium", self.workflow, 9),
            zizmor_finding("dangerous-triggers", "High", self.workflow, 0),
        ]

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    def parse(self, returncode: int, stdout: str) -> Results:
        """Parse a fake zizmor run."""
        results = Results(check="workflows", tool="zizmor", payload={"engine": "zizmor"})
        completed = subprocess.CompletedProcess(["zizmor"], returncode, stdout.encode(), b"some stderr")
        self.tool.parse(self.context, completed, results)
        return results

    def test_findings(self):
        """Findings exit codes give OK, relative files, the worst severity and normalised findings."""
        results = self.parse(13, json.dumps(self.report))
        self.assertEqual(results.status, Status.OK)
        payload = results.payload
        self.assertEqual(payload["exit_code"], 13)
        self.assertEqual(payload["raw_output"], "data/scanner_raw/zizmor.json")
        self.assertEqual(payload["stderr_tail"], "some stderr")
        self.assertEqual(payload["finding_count"], 2)
        self.assertEqual(payload["by_severity"], {"High": 1, "Medium": 1})
        self.assertEqual([finding["ident"] for finding in payload["findings"]], ["dangerous-triggers", "unpinned-uses"])
        self.assertEqual({finding["file"] for finding in payload["findings"]}, {".github/workflows/x.yml"})
        self.assertEqual(payload["worst_severity"], "High")
        self.assertEqual([finding.severity for finding in results.findings], [Severity.HIGH, Severity.MEDIUM])
        self.assertEqual(results.findings[0].location, Location(".github/workflows/x.yml", 1))
        self.assertEqual(results.findings[0].evidence, "confidence: High")
        self.assertEqual(results.findings[0].source_tool, "zizmor")
        self.assertEqual(results.artifacts, ["data/scanner_raw/zizmor.json"])
        self.assertEqual(
            (self.run.data_dir / "scanner_raw" / "zizmor.json").read_text(encoding="utf-8"), json.dumps(self.report)
        )

    def test_no_findings(self):
        """Exit code 0 with empty output is OK and clean."""
        results = self.parse(0, "")
        self.assertEqual(results.status, Status.OK)
        self.assertEqual(results.payload["finding_count"], 0)
        self.assertIsNone(results.payload["worst_severity"])

    def test_unexpected_exit_code(self):
        """An unexpected exit code is FAILED, even with valid JSON, and keeps the run record."""
        results = self.parse(2, json.dumps(self.report))
        self.assertEqual(results.status, Status.FAILED)
        self.assertTrue(results.unassessable)
        self.assertEqual(results.payload["exit_code"], 2)
        self.assertIn("raw_output", results.payload)
        self.assertIn("stderr_tail", results.payload)
        self.assertNotIn("findings", results.payload)
        self.assertEqual(results.errors, ["zizmor failed: exit code 2"])

    def test_not_json(self):
        """Output that is not JSON is FAILED."""
        results = self.parse(0, "not json")
        self.assertEqual(results.status, Status.FAILED)
        self.assertEqual(results.errors, ["zizmor output is not JSON"])

    def test_deep_mode_shares_the_summary(self):
        """deep_summaries re-exports the one zizmor summariser."""
        self.assertIs(deep_summaries.summarise_zizmor, zizmor_report.summarise_zizmor)
        self.assertIs(deep_summaries.ZIZMOR_SEVERITY_ORDER, zizmor_report.ZIZMOR_SEVERITY_ORDER)

    def test_metadata(self):
        """workflows is a lite, MIT-licensed check that runs zizmor."""
        self.assertEqual(self.tool.name, "workflows")
        self.assertEqual(self.tool.program, "zizmor")
        self.assertEqual(str(self.tool.mode), "lite")


if __name__ == "__main__":
    unittest.main()
