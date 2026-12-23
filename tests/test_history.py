"""The history check: triage rules, the Tool on a fixture clone, its schema, registry entry and wrapper."""

from __future__ import annotations

import datetime as dt
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from shutil import which
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from history_fixture import build_history_run, history_config, make_urlopen, not_found  # noqa: E402

from repo_risk.checks import PENDING_REVIEW, REGISTRY, Check, pending_review, run_check  # noqa: E402
from repo_risk.core import PLUGIN_ROOT, Run  # noqa: E402
from repo_risk.core.validation import validate  # noqa: E402
from repo_risk.history import cli, tags, triage  # noqa: E402
from repo_risk.history.constants import FS, LOG_FIELDS, SENSITIVE, WEIGHT  # noqa: E402
from repo_risk.history.gitlog import parse_commit  # noqa: E402
from repo_risk.tools import Mode, SelfDefinedTool  # noqa: E402

SCHEMA = "data/history.schema.json"
NOW = dt.datetime(2024, 6, 1, tzinfo=dt.UTC)


def commit(sha: str, date: str, **changes) -> dict:
    """A parsed commit by Alice touching README.md, with the given keys changed."""
    parsed = {
        "sha": sha,
        "parents": [],
        "author_name": "Alice",
        "author_email": "alice@example.com",
        "author_date": date,
        "committer_name": "Alice",
        "committer_email": "alice@example.com",
        "commit_date": date,
        "subject": sha,
        "files": [{"status": "M", "path": "README.md"}],
    }
    return parsed | changes


def reasons_by_sha(commits: list[dict], verification: dict | None = None) -> dict[str, list[str]]:
    """Triage the commits (newest first) and return each one's reasons."""
    triage.triage_signals(commits, verification or {}, {}, NOW)
    return {parsed["sha"]: parsed["triage_reasons"] for parsed in commits}


class CategorizeTests(unittest.TestCase):
    """File paths map to sensitive categories."""

    def test_categories(self):
        """Representative paths fall into their category, and a README into none."""
        for path, expected in (
            (".github/workflows/ci.yml", ["ci_workflow"]),
            ("build.sh", ["build_system"]),
            ("tests/fixtures/blob.bin", ["binary_fixture"]),
            ("lib/x.dll", ["prebuilt_binary"]),
            ("CLAUDE.md", ["agent_instructions"]),
            ("README.md", []),
        ):
            with self.subTest(path=path):
                self.assertEqual(triage.categorize(path), expected)

    def test_weights_name_categories(self):
        """Every weight belongs to a category."""
        self.assertLessEqual(set(WEIGHT), {name for name, _ in SENSITIVE})


class ParseCommitTests(unittest.TestCase):
    """One chunk of git log output."""

    def test_short_header(self):
        """An incomplete header is ignored."""
        self.assertIsNone(parse_commit(FS.join(["x"] * (len(LOG_FIELDS) - 1))))

    def test_files_and_subject(self):
        """Name-status lines become files (the new name of a rename) and the subject is cut."""
        head = FS.join(["sha", "p1 p2", "A", "a@x", "d1", "C", "c@x", "d2", "s" * 300])
        parsed = parse_commit(f"{head}\nM\tpath\nR100\told\tnew")
        self.assertEqual(parsed["files"], [{"status": "M", "path": "path"}, {"status": "R", "path": "new"}])
        self.assertEqual(parsed["subject"], "s" * 200)


class TriageTests(unittest.TestCase):
    """Metadata anomalies, on commits built by hand."""

    def test_future_date(self):
        """A commit dated after now is scored."""
        parsed = commit("new", "2024-06-04T00:00:00+00:00")
        self.assertIn("commit date is in the future", reasons_by_sha([parsed])["new"])
        self.assertEqual(parsed["triage_score"], 3)

    def test_earlier_than_parent(self):
        """A child committed before its parent is reported."""
        child = commit("child", "2024-05-01T00:00:00+00:00", parents=["parent"])
        parent = commit("parent", "2024-05-06T00:00:00+00:00")
        reasons = reasons_by_sha([child, parent])["child"]
        self.assertIn("commit dated earlier than its parent (clock skew or rewritten history)", reasons)

    def test_web_flow_committer(self):
        """GitHub's web-flow committer is not an author/committer mismatch."""
        parsed = commit(
            "merge", "2024-05-01T00:00:00+00:00", committer_name="GitHub", committer_email="noreply@github.com"
        )
        self.assertEqual(reasons_by_sha([parsed])["merge"], [])

    def test_signing_regression(self):
        """An unverified commit after a verified one by the same author is reported."""
        older = commit("older", "2024-05-01T00:00:00+00:00")
        newer = commit("newer", "2024-05-02T00:00:00+00:00")
        verification = {"older": {"verified": True}, "newer": {"verified": False, "reason": "unsigned"}}
        reasons = reasons_by_sha([newer, older], verification)["newer"]
        self.assertIn("unverified commit from an author whose earlier commits were verified (unsigned)", reasons)


class FixtureRun(unittest.TestCase):
    """A temporary directory, no GitHub token and the fixture's canned responses."""

    def setUp(self):
        """An empty temporary run root."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        token = mock.patch("repo_risk.core.http.github_token", return_value=None)
        token.start()
        self.addCleanup(token.stop)

    def check(self, urlopen, config: dict) -> dict:
        """Run the history check and return data/history.json, which must satisfy its schema."""
        with mock.patch("urllib.request.urlopen", urlopen):
            run = Run.create(self.root)
            run_check(Check.HISTORY, run, config=config)
        report = run.read("history.json")
        self.assertEqual([issue.line() for issue in validate(report, SCHEMA).issues], [])
        self.assertNotEqual(report["status"], "invalid")
        return report


@unittest.skipUnless(which("git"), "git is required")
class HistoryCheckTests(FixtureRun):
    """The Tool on a small bare clone."""

    def test_full_run(self):
        """Signals, diffs, tags, Software Heritage and force pushes of the fixture, with the envelope."""
        shas = build_history_run(self.root)
        with self.assertLogs("repo-risk", "INFO") as logs:
            report = self.check(make_urlopen(shas), history_config())
        self.assertIn("history: 4 commits, 2 signals, 2 diffs, 1 orphan tags", "\n".join(logs.output))
        self.assertEqual(
            (report["check"], report["tool"], report["status"], report["errors"], report["normalized_findings"]),
            ("history", "repo-risk", "ok", [], []),
        )
        self.assertEqual(report["artifacts"], [diff["file"] for diff in report["diffs"]])
        self.assertIn("window_extended", report)
        self.assertEqual(report["commits_reviewed"], 4)
        self.assertEqual(
            [entry["sha"] for entry in report["commits"]],
            [shas["fourth"], shas["third"], shas["second"], shas["first"]],
        )
        self.assert_signals(report, shas)
        self.assert_tags_and_archive(report, shas)

    def assert_signals(self, report: dict, shas: dict) -> None:
        """The signals, verification counts and saved diffs."""
        third, second = report["signals"]
        self.assertEqual((third["sha"], second["sha"]), (shas["third"], shas["second"]))
        for reason in (
            "touches binary_fixture (1)",
            "touches new_binary_file (1)",
            "touches build_system (1)",
            "first-time author (first commit inside the review window) changing sensitive paths",
            "author Bob differs from committer Carol",
        ):
            self.assertIn(reason, third["reasons"])
        self.assertIn(
            "unverified commit from an author whose earlier commits were verified (unsigned)", second["reasons"]
        )
        self.assertGreaterEqual(report["commits"][0]["triage_score"], 1)
        self.assertEqual((report["verified_share"], report["unverified_commits"]), (0.25, 1))
        self.assertEqual(len(report["diffs"]), 2)
        for diff in report["diffs"]:
            self.assertTrue((self.root / diff["file"]).is_file())

    def assert_tags_and_archive(self, report: dict, shas: dict) -> None:
        """Orphan tags, the Software Heritage comparison and the force pushes."""
        self.assertEqual(report["orphan_tags"], ["orphan"])
        by_name = {tag["tag"]: tag for tag in report["tags"]}
        self.assertEqual(by_name["v1.0"]["type"], "annotated")
        self.assertTrue(by_name["v1.0"]["reachable_from_any_branch"])
        self.assertEqual(by_name["v1.1"]["type"], "lightweight")
        heritage = report["software_heritage"]
        self.assertTrue(heritage["archived"])
        self.assertEqual(heritage["rewritten_tags"][0]["tag"], "v1.0")
        self.assertTrue(heritage["rewritten_tags"][0]["archived_on"])
        self.assertEqual(heritage["missing_now"], ["gone"])
        self.assertIs(heritage["default_branch_rewritten"], False)
        push = {"ref": "refs/heads/main", "before": "1" * 40, "after": shas["fourth"]}
        push |= {"timestamp": "2020-04-02T00:00:00Z", "actor": "mallory"}
        self.assertEqual(report["force_pushes"], [push])

    def test_no_clone(self):
        """Without a clone the check is failed and keeps the API data."""
        shas = build_history_run(self.root, clone=False)
        report = self.check(make_urlopen(shas), history_config())
        self.assertEqual((report["status"], report["history_available"], report["errors"]), ("failed", False, []))
        self.assertIn("note", report)
        self.assertEqual(len(report["api_commits"]), 2)
        self.assertNotIn("default_branch", report)

    def test_software_heritage_off(self):
        """With Software Heritage disabled there is no comparison."""
        shas = build_history_run(self.root)
        config = history_config()
        config["history"]["software_heritage"] = False
        self.assertIsNone(self.check(make_urlopen(shas), config)["software_heritage"])

    def test_api_failure(self):
        """With every request failing, the clone is still analysed and the failures are listed."""
        build_history_run(self.root)

        def refuse(request: urllib.request.Request, timeout: float | None = None) -> None:
            raise not_found(request.full_url)

        report = self.check(refuse, history_config())
        self.assertEqual(report["status"], "ok")
        errors = " ".join(report["errors"])
        for label in ("commits API", "force-push activity", "Software Heritage"):
            self.assertIn(label, errors)
        self.assertEqual(report["unverified_commits"], 0)
        self.assertTrue(report["signals"])


class HistorySchemaTests(unittest.TestCase):
    """Broken records are refused."""

    def test_broken_samples(self):
        """A wrong type or an unknown key is an issue, and writing it gives an invalid record."""
        valid = {
            "check": "history",
            "status": "failed",
            "tool": "repo-risk",
            "tool_version": None,
            "started": "2020-01-01T00:00:00+00:00",
            "finished": "2020-01-01T00:00:00+00:00",
            "artifacts": [],
            "errors": [],
            "normalized_findings": [],
            "engine": "native",
            "history_available": False,
            "window_days": 730,
            "max_commits": 300,
            "generated_at": "2020-01-01T00:00:00+00:00",
            "note": "none",
            "api_commits": {},
        }
        self.assertEqual(validate(valid, SCHEMA).issues, [])
        for broken in (valid | {"signals": "x"}, valid | {"surprise": 1}):
            self.assertTrue(validate(broken, SCHEMA).issues)
            with tempfile.TemporaryDirectory() as temp_root:
                run = Run.create(temp_root)
                run.write("history.json", broken)
                self.assertEqual(run.read("history.json")["status"], "invalid")


class HistoryRegistryTests(unittest.TestCase):
    """The registry entry."""

    def test_registered_pending_review(self):
        """A lite self-defined check with no decision yet, listed for review, with a schema."""
        tool = REGISTRY[Check.HISTORY]
        self.assertIsInstance(tool, SelfDefinedTool)
        self.assertEqual((tool.name, tool.mode, tool.decision, tool.license), ("history", Mode.LITE, None, None))
        self.assertIn(Check.HISTORY, PENDING_REVIEW)
        self.assertIn(Check.HISTORY, pending_review())
        self.assertTrue((PLUGIN_ROOT / "schemas" / SCHEMA).is_file())


class HistoryWrapperTests(unittest.TestCase):
    """scripts/history.py stays the entry point."""

    def test_help(self):
        """--help works in isolated mode."""
        completed = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts" / "history.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        for text in ("usage: history.py", "run_dir", "Checkpoint D data (native engine)"):
            self.assertIn(text, completed.stdout)

    def test_re_exports(self):
        """The former names come from the package, and history_tags.py is gone."""
        with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            import history  # noqa: PLC0415
        self.assertIs(history.categorize, triage.categorize)
        self.assertIs(history.main, cli.main)
        self.assertIs(history.swh_compare, tags.swh_compare)
        self.assertFalse((ROOT / "scripts" / "history_tags.py").exists())


if __name__ == "__main__":
    unittest.main()
