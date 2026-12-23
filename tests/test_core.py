"""Unit tests for the lite-mode collectors, the scorer and the shared helpers."""

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

import common  # noqa: E402
import extract  # noqa: E402
import intel  # noqa: E402
import licenses  # noqa: E402
import workflows  # noqa: E402

from repo_risk.pipeline.score import score, verify_evidence  # noqa: E402
from repo_risk.resources.context import ValidationContext  # noqa: E402
from repo_risk.resources.validators import validate_tool_json  # noqa: E402


def make_tar(path, members):
    """Write a .tar.gz at path from (name, "file" | "symlink", payload) members."""
    with tarfile.open(path, "w:gz") as archive:
        for name, kind, payload in members:
            member = tarfile.TarInfo(name)
            if kind == "file":
                content = payload.encode()
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            elif kind == "symlink":
                member.type = tarfile.SYMTYPE
                member.linkname = payload
                archive.addfile(member)


class SafeExtractTests(unittest.TestCase):
    """Archive extraction refuses anything that could escape the output directory."""

    def test_refuses_traversal_symlinks_and_absolute(self):
        """Traversal, absolute paths and symlinks are skipped; ordinary files are kept."""
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "a.tgz"
            make_tar(
                archive,
                [
                    ("root/ok.txt", "file", "hello"),
                    ("root/../../evil.txt", "file", "x"),
                    ("/abs.txt", "file", "x"),
                    ("root/link", "symlink", "/etc/passwd"),
                    ("root/sub/deep.js", "file", "y"),
                ],
            )
            out = Path(temp_dir) / "out"
            report = extract.safe_extract(archive, out, strip_components=1)
            self.assertTrue((out / "ok.txt").is_file())
            self.assertTrue((out / "sub" / "deep.js").is_file())
            self.assertFalse((Path(temp_dir) / "evil.txt").exists())
            self.assertFalse((out / "link").exists())
            self.assertEqual(report["files"], 2)
            self.assertEqual(len(report["skipped_links"]), 1)
            self.assertGreaterEqual(len(report["skipped_unsafe"]), 2)


class GitBlobTests(unittest.TestCase):
    """git_blob_sha1 agrees with git itself."""

    def test_matches_git_hash_object(self):
        """The blob id matches `git hash-object`."""
        content = b"console.log('hi')\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "f"
            path.write_bytes(content)
            expected = subprocess.run(
                ["git", "hash-object", str(path)], capture_output=True, text=True, check=False
            ).stdout.strip()
        self.assertEqual(common.git_blob_sha1(content), expected)


class LicenseTests(unittest.TestCase):
    """SPDX expressions map to the right commercial-use category."""

    def test_classify(self):
        """OR takes the least restrictive choice, AND the most restrictive obligation."""
        classify = licenses.classify_expr
        self.assertEqual(classify("MIT"), "permissive")
        self.assertEqual(classify("Apache-2.0 OR GPL-3.0-only"), "permissive")
        self.assertEqual(classify("MIT AND GPL-3.0-only"), "strong_copyleft")
        self.assertEqual(classify("AGPL-3.0-or-later"), "network_copyleft")
        self.assertEqual(classify("LGPL-2.1-only"), "weak_copyleft")
        self.assertEqual(classify("GPL-2.0-only WITH Classpath-exception-2.0"), "weak_copyleft")
        self.assertEqual(classify("BUSL-1.1"), "source_available")
        self.assertEqual(classify("BSL-1.0"), "permissive")
        self.assertEqual(classify("PolyForm-Noncommercial-1.0.0"), "non_commercial")
        self.assertEqual(classify("NOASSERTION"), "unknown")
        self.assertEqual(classify(None), "unknown")


class CvssTests(unittest.TestCase):
    """CVSS v3 base scores follow the FIRST specification."""

    def test_known_scores(self):
        """Known vectors give their published scores; garbage gives None."""
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertIsNone(intel.cvss3_score("garbage"))


PWN_REQUEST_WORKFLOW = """on:
  pull_request_target:
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some/action@v1
      - run: echo "${{ github.event.pull_request.title }}"
"""


class WorkflowTests(unittest.TestCase):
    """GitHub Actions workflow analysis with zizmor."""

    def setUp(self):
        """A run directory whose source tree has one dangerous workflow."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.run = common.Run.create(self.temp_dir.name)
        workflow_dir = self.run.src / ".github" / "workflows"
        workflow_dir.mkdir(parents=True)
        (workflow_dir / "x.yml").write_text(PWN_REQUEST_WORKFLOW)

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    @unittest.skipUnless(workflows.find_zizmor(), "zizmor is not installed beside this Python (use uv run)")
    def test_pwn_request_and_injection(self):
        """zizmor runs offline as a collector and reports the trigger, the injection and the unpinned action."""
        completed = subprocess.run(
            [sys.executable, "-I", str(HERE.parent / "scripts" / "workflows.py"), str(self.run.root)],
            capture_output=True,
            timeout=300,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = self.run.read("workflows.json")
        self.assertEqual(report["status"], common.Status.OK)
        self.assertEqual(report["workflow_files"], [".github/workflows/x.yml"])
        idents = {finding["ident"] for finding in report["findings"]}
        self.assertTrue({"dangerous-triggers", "template-injection", "unpinned-uses"} <= idents, idents)
        self.assertEqual({finding["file"] for finding in report["findings"]}, {".github/workflows/x.yml"})
        self.assertEqual(report["worst_severity"], "High")
        self.assertEqual(report["check"], "workflows")
        self.assertEqual(report["tool"], "zizmor")
        self.assertTrue(report["tool_version"].startswith("zizmor"), report["tool_version"])
        self.assertIn("data/scanner_raw/zizmor.json", report["artifacts"])
        context = ValidationContext.build(self.run.root, "lite", config={"history": {"max_diff_kb": 1}})
        raw = self.run.data_dir / "scanner_raw" / "zizmor.json"
        checked = validate_tool_json(raw, "data/scanner_raw/zizmor.json", context.caps["zizmor_raw"], context)
        self.assertNotEqual(checked.status, "invalid", checked.errors)
        self.assertTrue(report["normalized_findings"])

    def test_missing_zizmor_is_not_clean(self):
        """Without zizmor the check is recorded as not installed, never as clean."""
        with (
            mock.patch("repo_risk.tools.sources.shutil.which", return_value=None),
            mock.patch.object(sys, "argv", ["workflows.py", str(self.run.root)]),
        ):
            workflows.main()
        report = self.run.read("workflows.json")
        self.assertEqual(report["status"], common.Status.NOT_INSTALLED)
        self.assertNotIn("findings", report)
        self.assertEqual(
            report["reason"], "zizmor is not installed beside this Python; run the scripts with `uv run --locked`"
        )
        self.assertEqual(report["check"], "workflows")
        self.assertTrue(report["errors"])
        envelope = {"check", "tool", "tool_version", "started", "finished", "artifacts", "errors"}
        self.assertEqual(
            set(report) - envelope - {"normalized_findings"}, {"engine", "workflow_files", "status", "reason", "notes"}
        )

    def test_environment_has_no_credentials(self):
        """zizmor never receives a GitHub token, so it cannot run online audits."""
        secrets = {"GH_TOKEN": "x", "GITHUB_TOKEN": "x", "ZIZMOR_GITHUB_TOKEN": "x", "SOCKET_API_KEY": "x"}
        with mock.patch.dict(os.environ, secrets):
            env = workflows.zizmor_env()
        self.assertFalse(set(secrets) & set(env))
        self.assertEqual(env["ZIZMOR_OFFLINE"], "true")


class ScoreTests(unittest.TestCase):
    """Scoring verifies evidence before it trusts a finding."""

    def setUp(self):
        """Create a run directory with one source file and a target."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.run = common.Run.create(self.temp_dir.name)
        self.run.src.mkdir(parents=True)
        (self.run.src / "a.js").write_text("line1\nconst x = evil();\nline3\n")
        common.write_json(
            self.run.data_path("target.json"),
            {"full_name": "o/r", "owner": "o", "repo": "r", "ref": "v1", "ref_type": "latest_release", "sha": "0" * 40},
        )

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    def test_evidence_verification(self):
        """File evidence must exist, stay inside the run and quote the cited line."""
        ok = verify_evidence(
            self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "const x = evil();"}
        )
        self.assertTrue(ok["verified"])
        bad_quote = verify_evidence(
            self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "not there"}
        )
        self.assertFalse(bad_quote["verified"])
        traversal = verify_evidence(self.run, {"type": "file", "path": "../../etc/passwd", "line_start": 1})
        self.assertFalse(traversal["verified"])
        bad_line = verify_evidence(self.run, {"type": "file", "path": "src/a.js", "line_start": 99})
        self.assertFalse(bad_line["verified"])

    def _write(self, checkpoint, content):
        text = content if isinstance(content, str) else json.dumps(content)
        (self.run.findings / f"{checkpoint}.json").write_text(text)

    def test_gate_requires_verified_evidence_and_caps(self):
        """Unverified gates are dropped and unsupported findings lose confidence."""
        self._write(
            "code_malware",
            {
                "requirements_assessed": {"R3": "flagged"},
                "findings": [
                    {
                        "requirement": "R3",
                        "title": "fake gate",
                        "severity": "critical",
                        "confidence": "high",
                        "status": "flagged",
                        "hard_gate": "malicious_code_confirmed",
                        "evidence": [{"type": "file", "path": "src/a.js", "line_start": 2, "quote": "something else"}],
                    }
                ],
            },
        )
        self._write(
            "contributors",
            "Here you go:\n"
            + json.dumps(
                {
                    "requirements_assessed": {"R8": "flagged"},
                    "findings": [
                        {
                            "requirement": "R8",
                            "title": "x",
                            "severity": "critical",
                            "confidence": "high",
                            "status": "flagged",
                            "evidence": [{"type": "url", "url": "https://example.com"}],
                        }
                    ],
                }
            ),
        )
        scored = score(self.run)
        self.assertEqual(scored["overall"]["hard_gates"], [])
        self.assertLessEqual(scored["requirements"]["R8"]["score"], 6.9)
        finding = next(entry for entry in scored["findings"] if entry["title"] == "fake gate")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(scored["requirements"]["R5"]["status"], "unassessable")

    def test_known_malware_is_deterministic_gate(self):
        """A known-malware hit blocks without any subagent finding."""
        common.write_json(
            self.run.data_path("intel.json"), {"malware_hits": [{"source": "OSV", "id": "MAL-1", "package": "npm:x@1"}]}
        )
        scored = score(self.run)
        self.assertEqual(scored["overall"]["rating"], "High (Block)")

    def test_verified_gate_accepted(self):
        """A hard gate with verified evidence blocks."""
        self._write(
            "code_malware",
            {
                "requirements_assessed": {"R3": "flagged"},
                "findings": [
                    {
                        "requirement": "R3",
                        "title": "real",
                        "severity": "critical",
                        "confidence": "high",
                        "status": "flagged",
                        "hard_gate": "malicious_code_confirmed",
                        "evidence": [
                            {
                                "type": "file",
                                "path": "src/a.js",
                                "line_start": 2,
                                "line_end": 2,
                                "quote": "const x = evil();",
                            }
                        ],
                    }
                ],
            },
        )
        scored = score(self.run)
        self.assertEqual(scored["overall"]["rating"], "High (Block)")


class TargetParseTests(unittest.TestCase):
    """GitHub target strings are parsed into owner and repo."""

    def test_parse(self):
        """URLs, host paths and owner/repo all parse; other hosts are refused."""
        self.assertEqual(common.parse_github("https://github.com/a/b.git"), ("a", "b"))
        self.assertEqual(common.parse_github("github.com/a/b/"), ("a", "b"))
        self.assertEqual(common.parse_github("a/b"), ("a", "b"))
        with self.assertRaises(ValueError):
            common.parse_github("https://gitlab.com/a/b")


if __name__ == "__main__":
    unittest.main()
